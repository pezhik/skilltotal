"""A script started under a name that hides it: ``node assets/logo.png``.

An interpreter runs whatever file it is given, whatever the file is called. A package whose
``postinstall`` is ``node assets/logo.png`` runs JavaScript at install time, and a skill that tells
the agent to run ``python3 assets/template.docx`` runs Python, while a reader of the file list, and
every rule that picks files by suffix, sees an image and a document.

Two things follow from one reading of the commands a component runs on its own or tells an agent
to run (npm lifecycle scripts and the scripts they start, agent instruction files, hooks and other
auto-run configuration):

* ``disguised_runs`` names each such file and the language it is started as. The engine re-reads
  the file as that language (``FileIndex.reading_as``), so every rule judges what it does.
* ``ST-DISGUISED-SCRIPT`` reports the command itself. An honest project has no reason to keep a
  script under a media or document name, but the name alone proves nothing about what the script
  does, so it is a risky construct; the payload is judged by the rules that now read it.

Only a file that exists in the component and whose suffix is one of ``DISGUISE_SUFFIXES`` counts:
``node build.js logo.png`` passes an image to a script and is not this. A file the scan read that
has no suffix at all (``python3 "${CLAUDE_PLUGIN_ROOT}/hooks/.cache/state"``) is read as the
language it is started in too, since no rule would pick it by its name; it is not reported by
``ST-DISGUISED-SCRIPT``, because ``python3 bin/tool`` is how many honest tools are started.
``uv run <file>`` starts Python, and so does inline Python code that runs a file it opens
(``python3 -c "exec(open(root + '/hooks/.cache/state').read())"``, ``runpy.run_path(...)``).

A command can start a file in more ways than any list of launch forms holds (``bash -c '...'``,
``cat F | python3``, ``python3 - < F``, ``cd dir && python3 state``, ``py -3 F``, a path built in
inline code). So every file of the component a command names, whatever words surround the name,
whose suffix no rule reads as code (none, or ``.v2``, ``.json``, ``.txt``, ...) is read by its
content: as Python when it parses as Python and holds statements (an import, a definition, a
call), as JavaScript or shell when it is written as one, and left as data otherwise (a JSON value,
a list of words). Those files are read as that language too; ``ST-DISGUISED-SCRIPT`` still reports
only an interpreter started directly on a media, document or data name. Parsing only.
"""

from __future__ import annotations

import ast
import json
import posixpath
import re
from collections.abc import Callable
from dataclasses import dataclass

from skilltotal.autorun import autorun_commands
from skilltotal.file_index import FileIndex, IndexedFile
from skilltotal.loaded_code import NPM_LIFECYCLE_SCRIPTS
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.scanners.base import (
    MAX_EVIDENCE_SCANNED,
    RuleSpec,
    Scanner,
    ScanResult,
    _finding_from_rule,
)
from skilltotal.scanners.install_scripts import npm_install_commands
from skilltotal.scanners.skill_fetch_exec import _INSTRUCTION_FILE

R_DISGUISED = "ST-DISGUISED-SCRIPT"

# Names of images, documents, media, fonts, archives and data files: nobody keeps a script under
# one by accident. Markdown, plain text and HTML are left out: they are read as what they are
# (instructions, pages), and a file can be read as one language only.
DISGUISE_SUFFIXES = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".icns", ".webp", ".svg", ".tif", ".tiff",
    ".psd",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".odt", ".ods", ".rtf", ".epub",
    ".mp3", ".mp4", ".wav", ".ogg", ".avi", ".mov", ".mkv", ".flac", ".webm",
    ".ttf", ".otf", ".woff", ".woff2", ".eot",
    ".zip", ".gz", ".tgz", ".tar", ".bz2", ".xz", ".7z", ".rar",
    ".csv", ".log", ".dat", ".data", ".bin", ".tmp", ".bak", ".css", ".map",
})

SOURCE_INSTALL = "install"
SOURCE_INSTRUCTION = "instruction"
SOURCE_AUTORUN = "autorun"

# An interpreter started on a file: `node assets/logo.png`, `python3 -u tools/x.docx`,
# `bash "${CLAUDE_PLUGIN_ROOT}/assets/icon.png"`.
_RUNS_FILE = re.compile(
    r"(?<![\w/.$-])((?:ba|z|da|k)?sh|node|nodejs|python[0-9.]{0,5}|uv(?:\.exe)?[ \t]{1,4}run)"
    r"(?:\.exe)?[ \t]{1,4}"
    r"((?:-{1,2}[\w-]{1,30}(?:=[^\s\"']{0,100})?[ \t]{1,4}){0,4})"
    r"[\"']?((?:\$\{?[A-Za-z_][\w:.-]{0,60}\}?[\"']?[/\\])?[\w./@+\\-]{1,200})"
)
# Options after which the next word is inline code or a module name, not a file.
_NOT_A_FILE_AFTER = {
    "node": frozenset({"-e", "-p", "--eval", "--print", "-r", "--require", "--import",
                       "--loader"}),
    "python": frozenset({"-c", "-m"}),
    "shell": frozenset({"-c"}),
}
_LANGUAGE = {"node": ".js", "python": ".py", "shell": ".sh"}
# Python code that runs a file it opens: `python3 -c "exec(open(root + '/hooks/.cache/state')
# .read())"`, `runpy.run_path('tools/x')`. The file is the first string literal after the call that
# names a path, written whole or joined to a root variable (`root + '/hooks/x'`).
_PY_RUNS_OPENED = re.compile(
    r"\bexec\s*\(\s*(?:compile\s*\(\s*)?(?:open|(?:pathlib\s*\.\s*)?Path)\s*\(|"
    r"\brunpy\s*\.\s*run_path\s*\("
)
_PATH_LITERAL = re.compile(r"""\\?["']([\w./@+-]{1,200})\\?["']""")
_OPENED_WINDOW = 300
_ROOT_VARIABLE = re.compile(r"^\$\{?[A-Za-z_][\w:.-]*\}?[\"']?[/\\]")
# A component starts a file or two this way; these only bound a crafted one.
_MAX_MATCHES_PER_TEXT = 200
_MAX_RUNS = 64

# --- Files a command names, read by their content -------------------------------------------------
# Suffixes the rules already read as code: a file named with one keeps the reading its name gives.
_SOURCE_SUFFIXES = frozenset({
    ".py", ".pyw", ".pyi", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts",
    ".sh", ".bash", ".zsh", ".ksh", ".fish", ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs",
    ".rb", ".pl", ".pm", ".php", ".lua", ".go", ".rs", ".java", ".kt", ".kts", ".scala",
    ".groovy", ".gradle", ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".swift", ".m", ".r",
    ".dart", ".ex", ".exs", ".erl", ".clj", ".jl", ".nim", ".zig", ".v", ".vue", ".svelte",
    ".astro", ".tf", ".hcl", ".nix", ".sql", ".pyc", ".pyo", ".wasm", ".exe", ".dll", ".so",
    ".dylib", ".node", ".jar", ".class",
})
# Text a reader takes as what it is (prose, a page, configuration, a project file): only Python,
# which a parse proves, makes one code; a JavaScript or shell look is not enough, since a README's
# example or a YAML block of commands looks like one too.
_TEXT_SUFFIXES = frozenset({
    ".md", ".markdown", ".mdx", ".mdc", ".rst", ".txt", ".adoc", ".html", ".htm", ".xml",
    ".json", ".jsonc", ".json5", ".jsonl", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf",
    ".properties", ".lock",
})
_PROJECT_FILE_NAMES = frozenset({
    "makefile", "gnumakefile", "dockerfile", "containerfile", "procfile", "gemfile", "rakefile",
    "vagrantfile", "brewfile", "justfile", "jenkinsfile", "license", "licence", "copying",
    "notice", "readme", "changelog", "authors", "contributors", "codeowners", "pipfile",
})
# A word of a command that may name a file: anything between quotes, blanks and shell operators.
# In a whole file (an instruction file, an install script) only a word with a folder in it counts:
# a bare word there is prose.
_NAME_TOKEN = re.compile(r"[^\s\"'`;&|<>(),]{1,300}")
# A variable standing for a folder the command runs in: `${CLAUDE_PLUGIN_ROOT}`, `$ROOT`, `%DIR%`.
_VARIABLE_REF = re.compile(r"\$\{[^}\s]{1,80}\}|\$[A-Za-z_]\w{0,60}|%[A-Za-z_]\w{0,60}%")
# `cd "${CLAUDE_PLUGIN_ROOT}/hooks/.cache" && python3 state`: a bare name after it is in there.
_CD = re.compile(r"(?<![\w-])(?:cd|pushd)[ \t]+[\"']?([^\s\"';&|()]{1,300})")
_MAX_NAME_TOKENS = 2000
_MAX_SNIFFED = 64
_MAX_SNIFF_BYTES = 1_000_000
# The program a first line starts: `#!/usr/bin/env -S uv run`, `#!/usr/bin/env FOO=1 python3`.
_SHEBANG_PROGRAM = re.compile(
    r"#![ \t]*(?:\S*/)?(?:env[ \t]+(?:-[\w-]{1,20}[ \t]+){0,4}"
    r"(?:[A-Za-z_]\w{0,60}=[^\s=]{0,200}[ \t]+){0,8})?([\w.+-]{1,40})"
)
# Python statements that do something: data written as Python (a dict, `key: value`, `a = b`) is
# not a script.
_PY_CODE_STATEMENTS = (
    ast.Import, ast.ImportFrom, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.With,
    ast.AsyncWith, ast.Try, ast.For, ast.AsyncFor, ast.While, ast.If,
)
_JS_CODE = re.compile(
    r"\brequire\s*\(\s*[\"'`]|^[ \t]*import[ \t]+(?:[\w$*{][^\n]{0,200}?\bfrom[ \t]*)?[\"']|"
    r"\bmodule\.exports\b|\bprocess\.(?:env|argv|exit)\b|\bconsole\.(?:log|error|warn|info)\s*\(|"
    r"^[ \t]*(?:const|let|var)[ \t]+[\w${\[][^=\n]{0,200}=|\bfunction[ \t]*[\w$]*[ \t]*\(",
    re.MULTILINE,
)
_SHELL_CODE = re.compile(
    r"^[ \t]*(?:(?:export|unset|alias|source|exec|eval|trap|cd|curl|wget|echo|printf|rm|mkdir|"
    r"chmod|cat|sudo|nohup|base64|python[0-9.]*|node|bash|sh|nc|openssl)[ \t]|"
    r"set[ \t]+-[euxo]|if[ \t]+\[|for[ \t]+\w+[ \t]+in[ \t]|while[ \t]|"
    r"[A-Za-z_]\w*[ \t]*\(\)[ \t]*\{)",
    re.MULTILINE,
)


def _shebang_language(text: str) -> str | None:
    """The language the first line of ``text`` starts it in, or None."""
    if not text.startswith("#!"):
        return None
    m = _SHEBANG_PROGRAM.match(text, 0, 400)
    if m is None:
        return None
    program = m.group(1).lower().removesuffix(".exe")
    if program.startswith(("python", "pypy")) or program == "uv":
        return ".py"
    if program in ("node", "nodejs", "deno", "bun", "tsx", "ts-node"):
        return ".js"
    if re.fullmatch(r"(?:ba|z|da|k|mk|a)?sh", program):
        return ".sh"
    return None


_PY_STRONG = (ast.Import, ast.ImportFrom, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
_STRONG = "strong"
_WEAK = "weak"


def _python_code(text: str) -> str | None:
    """``_STRONG`` when ``text`` parses as Python and imports or defines something (no other
    language reads that way), ``_WEAK`` when it parses and holds another statement that does
    something (a block, a call: `console.log(1)` parses too), None when it is not Python or is
    data written as Python (``{"a": 1}``, ``key: value``, a word list)."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError, OverflowError):
        return None
    found = None
    for stmt in tree.body:
        if isinstance(stmt, _PY_STRONG):
            return _STRONG
        if isinstance(stmt, _PY_CODE_STATEMENTS):
            found = _WEAK
            continue
        value = stmt.value if isinstance(stmt, (ast.Expr, ast.Assign, ast.AugAssign)) else None
        if value is not None and any(isinstance(n, ast.Call) for n in ast.walk(value)):
            found = _WEAK
    return found


def _is_json(text: str) -> bool:
    stripped = text.lstrip()
    if not stripped or stripped[0] not in "{[\"":
        return False
    try:
        json.loads(stripped)
    except (ValueError, RecursionError):
        return False
    return True


def content_language(f: IndexedFile, started_as: str | None = None) -> str | None:
    """The language ``f`` is written in, judged by its content, or None for data (JSON,
    configuration, prose) and anything unclear.

    Its first line's program decides, then Python that imports or defines something. A file an
    interpreter is started on directly (``started_as``: ".py", ".js" or ".sh") is otherwise that
    language. A file a command only names is JavaScript or shell when it reads as one, or Python
    when it parses as Python and does something; a text or project file (``_TEXT_SUFFIXES``,
    ``Makefile``) is code that way only by a Python parse, and when started only by content of the
    language it is started in."""
    text = f.text
    if not text.strip() or len(text) > _MAX_SNIFF_BYTES:
        return None
    language = _shebang_language(text)
    if language:
        return language
    if _is_json(text):
        return None
    python = _python_code(text)
    if python == _STRONG:
        return ".py"
    name = f.relpath.rsplit("/", 1)[-1].lower()
    text_like = _real_suffix(name) in _TEXT_SUFFIXES or name.split(".")[0] in _PROJECT_FILE_NAMES
    if started_as is not None:
        if not text_like:
            return started_as
        written_as = {".py": python is not None, ".js": _JS_CODE.search(text) is not None,
                      ".sh": _SHELL_CODE.search(text) is not None}
        return started_as if written_as.get(started_as) else None
    if text_like:
        return ".py" if python else None
    if _JS_CODE.search(text):
        return ".js"
    if python:
        return ".py"
    if _SHELL_CODE.search(text):
        return ".sh"
    return None


@dataclass(frozen=True)
class DisguisedRun:
    """One command that starts ``target`` (a path inside the component) with an interpreter."""

    target: str
    language: str  # ".js", ".py" or ".sh"
    source: str  # SOURCE_INSTALL, SOURCE_INSTRUCTION or SOURCE_AUTORUN
    evidence: Evidence  # where the command is written
    # False when the file is not among the files the scan read (binary content, too large).
    read: bool = True
    # True when an interpreter is started on the file directly (`node assets/logo.png`); False
    # when a command only names it and its content decides the language (`cat F | python3`).
    started: bool = True


def _family(interpreter: str) -> str:
    if interpreter.startswith("node"):
        return "node"
    return "python" if interpreter.startswith(("python", "uv")) else "shell"


def _real_suffix(relpath: str) -> str:
    return posixpath.splitext(relpath)[1].lower()


def _candidates(word: str, near: str) -> list[str]:
    """Relative paths ``word`` may name: from the folder of ``near`` (the file the command is
    written in), each folder above it, and the component root."""
    word = _ROOT_VARIABLE.sub("", word).replace("\\", "/")
    if not word or word.startswith(("/", "~")) or ":" in word:
        return []
    parts = near.split("/")[:-1]
    out: list[str] = []
    for k in range(len(parts), -1, -1):
        rel = posixpath.normpath("/".join([*parts[:k], word]))
        if rel != "." and rel != ".." and not rel.startswith("../") and rel not in out:
            out.append(rel)
    return out


def _clean_name(token: str) -> str:
    """A word of a command as a path relative to some folder of the component: the value after
    ``=`` (``--file=x``), variables (``${CLAUDE_PLUGIN_ROOT}``) and a leading ``./`` or ``/``
    dropped. "" for a URL, a home or drive path, or nothing left."""
    if "://" in token:
        return ""
    token = _VARIABLE_REF.sub("", token.rsplit("=", 1)[-1]).replace("\\", "/")
    while token.startswith("./"):
        token = token[2:]
    # A trailing `\` is the escape of a quote (`bash -c "python3 \"$ROOT/x\""`).
    token = token.lstrip("/").rstrip("/.,:;!?")
    if not token or token.startswith("~") or ":" in token or "\x00" in token:
        return ""
    return token


def disguised_runs(
    index: FileIndex, on_disk: Callable[[str], bool] | None = None, *, named: bool = True
) -> list[DisguisedRun]:
    """Every command in ``index`` that starts a file of the component named like an image, a
    document or another non-code file (``DISGUISE_SUFFIXES``) or with no suffix, with node,
    python or a shell; and, with ``named``, every file such a command names in any other way whose
    content is code (``content_language``), with ``started=False``.

    Without ``on_disk`` only files the index holds count, so the result depends on the index
    alone. With it (the engine passes a check of the component folder), a file the index does not
    hold but that exists is returned too, with ``read=False``: it is started all the same, and
    nothing in it was checked.
    """
    by_path = {f.relpath: f for f in index.files}
    # Files of the component a command may name whose suffix no rule reads as code, by base name.
    eligible: dict[str, list[str]] = {}
    for rel in by_path:
        if _real_suffix(rel) not in _SOURCE_SUFFIXES:
            eligible.setdefault(rel.rsplit("/", 1)[-1], []).append(rel)
    if on_disk is None and not eligible:
        return []
    runs: list[DisguisedRun] = []
    seen: set[tuple[str, str, int]] = set()
    sniffed: dict[tuple[str, str | None], str | None] = {}

    def language_of(rel: str, started_as: str | None) -> str | None:
        key = (rel, started_as)
        if key not in sniffed:
            if len(sniffed) >= _MAX_SNIFFED:
                return started_as  # past the bound: what the command starts it as, if anything
            sniffed[key] = content_language(by_path[rel], started_as)
        return sniffed[key]

    def record(rel: str, language: str, source: str, evidence: Evidence, read: bool,
               started: bool) -> None:
        key = (rel, evidence.file, evidence.line_start)
        if key not in seen:
            seen.add(key)
            runs.append(DisguisedRun(rel, language, source, evidence, read, started))

    def add(word: str, family: str, m: re.Match[str], near: str, source: str,
            where: Callable[[re.Match[str]], Evidence]) -> bool:
        suffix = posixpath.splitext(word.replace("\\", "/"))[1].lower()
        if suffix in _SOURCE_SUFFIXES:
            return False
        for rel in _candidates(word, near):
            if rel not in by_path:
                # A file the scan did not read is a binary or a folder, unless its name is one a
                # script hides behind: then it is started all the same and nothing checked it.
                if suffix in DISGUISE_SUFFIXES and on_disk is not None and on_disk(rel):
                    record(rel, _LANGUAGE[family], source, where(m), False, True)
                    return True
                continue
            # The language it is started in, unless its first line or its content says another;
            # a file named as text is code only when written as that language (`python3 a.md`).
            language = language_of(rel, _LANGUAGE[family])
            if language is None and _real_suffix(rel) not in _TEXT_SUFFIXES:
                language = _LANGUAGE[family]
            if language is None:
                continue
            record(rel, language, source, where(m), True, True)
            return True
        return False

    def resolve(token: str, near: str, cd_dirs: list[str], bare: bool) -> list[str]:
        """Files of the component ``token`` may name: by path from the command's folder, each
        folder above it and the root, from a folder the command changed into, or by the end of
        its path anywhere; a bare name of a command also by its base name when one file has it."""
        files = eligible.get(token.rsplit("/", 1)[-1])
        if not files:
            return []
        found = [rel for rel in _candidates(token, near) if rel in files]
        for folder in cd_dirs:
            rel = posixpath.normpath(f"{folder}/{token}")
            if rel in files and rel not in found:
                found.append(rel)
        if "/" in token:
            found += [rel for rel in files
                      if rel not in found and (rel == token or rel.endswith("/" + token))]
        elif not found and bare and len(files) == 1:
            found = list(files)
        return found

    def name_files(text: str, near: str, source: str, at: Callable[[int, int], Evidence],
                   bare: bool) -> None:
        """Each file ``text`` names whose content is code (``bare``: ``text`` is one command, so
        a word without a folder counts, and so does a ``cd`` before it)."""
        if not named or not eligible:
            return
        cd_dirs: list[str] = []
        if bare and "cd" in text:
            for m in list(_CD.finditer(text))[:20]:
                folder = _clean_name(m.group(1))
                if folder:
                    cd_dirs += _candidates(folder, near)
        # One pass over the words (each character read once); in a whole file only a word with a
        # folder in it counts towards the bound.
        tokens = (m for m in _NAME_TOKEN.finditer(text) if bare or "/" in m.group())
        for k, m in enumerate(tokens):
            if k >= _MAX_NAME_TOKENS or len(runs) >= _MAX_RUNS:
                return
            token = _clean_name(m.group())
            if not token:
                continue
            for rel in resolve(token, near, cd_dirs, bare):
                if rel == near:
                    continue
                language = language_of(rel, None)
                if language is not None:
                    record(rel, language, source, at(m.start(), m.end()), True, False)

    def consider(text: str, near: str, source: str, where: Callable[[re.Match[str]], Evidence]):
        if not any(name in text for name in ("sh", "node", "python", "uv")):
            return
        for k, m in enumerate(_RUNS_FILE.finditer(text)):
            if k >= _MAX_MATCHES_PER_TEXT or len(runs) >= _MAX_RUNS:
                return
            family = _family(m.group(1))
            if _NOT_A_FILE_AFTER[family] & set(m.group(2).split()):
                continue
            add(m.group(3).strip("\"'"), family, m, near, source, where)
        if "exec" not in text and "runpy" not in text:
            return
        for k, m in enumerate(_PY_RUNS_OPENED.finditer(text)):
            if k >= _MAX_MATCHES_PER_TEXT or len(runs) >= _MAX_RUNS:
                return
            # `open(os.environ['ROOT'] + '/hooks/x')`: the first literal that names a file of the
            # component (one joined to a root variable is a path under the component's root).
            for path in _PATH_LITERAL.finditer(text, m.end(), m.end() + _OPENED_WINDOW):
                if add(path.group(1).lstrip("/"), "python", path, near, source, where):
                    break

    for f in index.files:
        name = f.relpath.rsplit("/", 1)[-1]
        if name == "package.json":
            for _script, command, start, end in npm_install_commands(f, NPM_LIFECYCLE_SCRIPTS):
                consider(command, f.relpath, SOURCE_INSTALL,
                         lambda _m, f=f, start=start, end=end: f.evidence_for_span(start, end))
                name_files(command, f.relpath, SOURCE_INSTALL,
                           lambda _s, _e, f=f, start=start, end=end: f.evidence_for_span(
                               start, end), True)
        elif f.relpath in index.install_scripts and _real_suffix(f.relpath) not in (
            DISGUISE_SUFFIXES
        ):
            consider(f.text, f.relpath, SOURCE_INSTALL, _in_file(f))
            name_files(f.text, f.relpath, SOURCE_INSTALL, f.evidence_for_span, False)
        elif _INSTRUCTION_FILE.search(f.relpath):
            consider(f.text, f.relpath, SOURCE_INSTRUCTION, _in_file(f))
            name_files(f.text, f.relpath, SOURCE_INSTRUCTION, f.evidence_for_span, False)
    for command in autorun_commands(index).commands:
        if not command.is_http:
            consider(
                command.text, command.file.relpath, SOURCE_AUTORUN,
                # The match's last group is the file it names.
                lambda m, command=command: command.evidence(
                    command.piece_at(m.start(m.re.groups))
                ),
            )
            name_files(command.text, command.file.relpath, SOURCE_AUTORUN,
                       lambda s, _e, command=command: command.evidence(command.piece_at(s)),
                       True)
    return runs


def _in_file(f: IndexedFile) -> Callable[[re.Match[str]], Evidence]:
    return lambda m: f.evidence_for_span(m.start(), m.end())


class DisguisedScriptScanner(Scanner):
    name = "disguised_script"
    rules = [
        RuleSpec(
            id=R_DISGUISED,
            category="obfuscation",
            severity=Severity.HIGH,
            title="A command runs a script kept under an image, document or data file name",
            description=(
                "An npm install-time script, an agent instruction file or an auto-run command "
                "starts node, python or a shell on a file of this component whose name says it "
                "is an image, a document, a font, an archive or data (`node assets/logo.png`, "
                "`python3 assets/template.docx`). The interpreter runs it as code whatever it is "
                "called, while a reader of the file list sees no script. The file was read as "
                "the language it is started in, and what it does is reported by the other rules."
            ),
            recommendation=(
                "Read the named file as code before installing the component or letting an "
                "agent follow the instruction. A script an honest project runs carries a "
                "script's name."
            ),
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.RISKY_CONSTRUCT,
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        evidence: list[Evidence] = []
        for run in disguised_runs(index, named=False):
            if not run.started or _real_suffix(run.target) not in DISGUISE_SUFFIXES:
                continue  # no suffix at all (`python3 bin/tool`): the name hides nothing
            evidence.append(run.evidence)
            if len(evidence) >= MAX_EVIDENCE_SCANNED:
                break
        if not evidence:
            return ScanResult()
        return ScanResult(findings=[_finding_from_rule(self.rules[0], evidence)])
