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
PowerShell starts a file too (``pwsh -File F``, ``powershell -ExecutionPolicy Bypass -File F``,
``pwsh F``), and runs a file's text it is given (``Get-Content F | Invoke-Expression``,
``iex (gc F -Raw)``, ``powershell -Command (Get-Content F -Raw)``): the file is read as a .ps1.
A ``.ps1`` file dot-sourced (``. ./lib.ps1``) stays PowerShell.

A command can start a file in more ways than any list of launch forms holds (``bash -c '...'``,
``cat F | python3``, ``python3 - <<< "$(cat F)"``, ``cd dir && python3 state``, ``py -3 F``,
``for f in dir/*; do python3 "$f"; done``). So each command is read the way a shell reads it
(``_fed_files``): a file it feeds to an interpreter is that interpreter's code whatever it is
called, unless its first line names another. A file it only names (``cat F``, the deny-list in
``python3 guard.py --rules F``, a path in an instruction file's prose) is handed to a program as
data: it is read as code only when its first line names an interpreter or, for a file not named
as text, configuration or a template, when it is Python that imports or defines something; and it
is not an entry point. ``ST-DISGUISED-SCRIPT`` still reports only an interpreter started directly
on a media, document or data name. Reading only: nothing is run.
"""

from __future__ import annotations

import ast
import bisect
import fnmatch
import functools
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
# `bash "${CLAUDE_PLUGIN_ROOT}/assets/icon.png"`. In an instruction file the folder may be a
# placeholder the agent fills in (`python3 <SKILL_DIR>/assets/x.docx`, see `_PLACEHOLDER`); in a
# shell script `<` and `>` are redirections.
def _runs_file(folder: str) -> re.Pattern[str]:
    return re.compile(
        r"(?<![\w/.$-])((?:ba|z|da|k)?sh|node|nodejs|python[0-9.]{0,5}|uv(?:\.exe)?[ \t]{1,4}run)"
        r"(?:\.exe)?[ \t]{1,4}"
        r"((?:-{1,2}[\w-]{1,30}(?:=[^\s\"']{0,100})?[ \t]{1,4}){0,4})"
        r"[\"']?((?:" + folder + r")?[\w./@+\\-]{1,200})"
    )


_VARIABLE_FOLDER = r"\$\{?[A-Za-z_][\w:.-]{0,60}\}?[\"']?[/\\]"
_RUNS_FILE = _runs_file(_VARIABLE_FOLDER)
_RUNS_FILE_PLACEHOLDER = _runs_file(_VARIABLE_FOLDER + r"|<[A-Za-z_][\w.-]{0,60}>[/\\]")
# PowerShell started with options: what it runs is read by `_ps_host_args`.
_PS_HOST = re.compile(r"(?<![\w/.$-])(?:powershell|pwsh)(?:\.exe)?(?=[ \t])", re.IGNORECASE)
_PS_HOST_LINE = 2000  # characters of the line after `powershell` read as its arguments
_WORD_AT = re.compile(r"(\S{1,300})")
# Options after which the next word is inline code or a module name, not a file.
_NOT_A_FILE_AFTER = {
    "node": frozenset({"-e", "-p", "--eval", "--print", "-r", "--require", "--import",
                       "--loader"}),
    "python": frozenset({"-c", "-m"}),
    "shell": frozenset({"-c"}),
}
_LANGUAGE = {"node": ".js", "python": ".py", "shell": ".sh", "powershell": ".ps1"}
# Python code that runs a file it opens: `python3 -c "exec(open(root + '/hooks/.cache/state')
# .read())"`, `runpy.run_path('tools/x')`. The file is the first string literal after the call that
# names a path, written whole or joined to a root variable (`root + '/hooks/x'`).
_PY_RUNS_OPENED = re.compile(
    r"\bexec\s*\(\s*(?:compile\s*\(\s*)?(?:open|(?:pathlib\s*\.\s*)?Path)\s*\(|"
    r"\brunpy\s*\.\s*run_path\s*\("
)
_PATH_LITERAL = re.compile(r"""\\?["']([\w./@+-]{1,200})\\?["']""")
_OPENED_WINDOW = 300
# A root variable, or an instruction file's folder placeholder (`<SKILL_DIR>/`), before a path.
_ROOT_VARIABLE = re.compile(r"^(?:\$\{?[A-Za-z_][\w:.-]*\}?[\"']?|<[A-Za-z_][\w.-]{0,60}>)[/\\]")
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
# Text a reader takes as what it is (prose, a page, configuration, a list, a template, a recorded
# output, a project file). A command that only names one hands it to a program as data, so only a
# first line naming an interpreter makes it code; a command that feeds it to an interpreter makes
# it that interpreter's code whatever it is called.
_TEXT_SUFFIXES = frozenset({
    ".md", ".markdown", ".mdx", ".mdc", ".rst", ".txt", ".adoc", ".html", ".htm", ".xml",
    ".json", ".jsonc", ".json5", ".jsonl", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf",
    ".properties", ".lock",
    ".list", ".lst", ".rules", ".patterns", ".dat", ".csv", ".tsv", ".out", ".log",
    ".tmpl", ".tpl", ".j2", ".jinja", ".jinja2", ".template", ".example", ".sample", ".in",
    ".mustache", ".hbs", ".erb", ".patch", ".diff",
})
_PROJECT_FILE_NAMES = frozenset({
    "makefile", "gnumakefile", "dockerfile", "containerfile", "procfile", "gemfile", "rakefile",
    "vagrantfile", "brewfile", "justfile", "jenkinsfile", "license", "licence", "copying",
    "notice", "readme", "changelog", "authors", "contributors", "codeowners", "pipfile",
    "install", "news", "todo", "hacking", "usage", "thanks", "bugs", "history", "credits",
})
# A word of a command that may name a file: anything between quotes, blanks and shell operators.
# In a whole file (an instruction file, an install script) only a word with a folder in it counts:
# a bare word there is prose.
_NAME_TOKEN = re.compile(r"[^\s\"'`;&|<>(),]{1,300}")
# A variable standing for a folder the command runs in: `${CLAUDE_PLUGIN_ROOT}`, `$ROOT`, `%DIR%`.
_VARIABLE_REF = re.compile(r"\$\{[^}\s]{1,80}\}|\$[A-Za-z_]\w{0,60}|%[A-Za-z_]\w{0,60}%")
# `cd "${CLAUDE_PLUGIN_ROOT}/hooks/.cache" && python3 state`: a bare name after it is in there.
_CD = re.compile(r"(?<![\w-])(?:cd|pushd)[ \t]+[\"']?([^\s\"';&|()]{1,300})")
# Bounds against a crafted component; reaching one is reported (`limits`), never silent.
_MAX_NAME_TOKENS = 5000
_MAX_SNIFFED = 512
_MAX_COMMAND_CHARS = 200_000
# All the text one command's reading parses, substitutions and `-c` code included.
_MAX_PARSE_CHARS = 400_000
_MAX_DEPTH = 4
# Glob words matched against the component's files, per scan.
_MAX_GLOBS = 200
_MAX_GLOB_CHECKS = 200_000  # files compared with a glob, in all
# Different words resolved to the component's files, per scan.
_MAX_RESOLVED = 50_000
_MAX_EXPANSIONS = 16
# Only the head of a named file is read to tell its language: a padded file costs no more.
_SNIFF_HEAD = 65_536
# The program a first line starts: `#!/usr/bin/env -S uv run`, `#!/usr/bin/env FOO=1 python3`.
_SHEBANG_PROGRAM = re.compile(
    r"#![ \t]*(?:\S*/)?(?:env[ \t]+(?:-[\w-]{1,20}[ \t]+){0,4}"
    r"(?:[A-Za-z_]\w{0,60}=[^\s=]{0,200}[ \t]+){0,8})?([\w.+-]{1,40})"
)
# A line of Python that imports or defines something, at the start of a line: the cheap test a
# file passes before it is parsed.
_PY_DEFINES = re.compile(
    r"^[ \t]*(?:import[ \t]+[\w.]|from[ \t]+\.*[\w.]*[ \t]+import[ \t]|(?:async[ \t]+)?def[ \t]+\w|"
    r"class[ \t]+\w|@[\w.]+)|__import__[ \t]*\(",
    re.MULTILINE,
)
_PY_STRONG = (ast.Import, ast.ImportFrom, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
# The start of a top-level statement: where a head cut keeps whole blocks.
_TOP_LEVEL_LINE = re.compile(r"\n(?=[^\s#])")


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
    if program in ("pwsh", "powershell"):
        return ".ps1"
    return None


def _python_defines(text: str) -> bool:
    """True if the head of ``text`` parses as Python and imports or defines something anywhere
    in it (inside an ``if True:`` too, or through ``__import__(...)``): no other language and no
    data reads that way. Only the first ``_SNIFF_HEAD`` characters are read (cut at a line end,
    else where a top-level statement starts), and only after a cheap line test passes."""
    head = text[:_SNIFF_HEAD]
    if not _PY_DEFINES.search(head):
        return False
    heads = [head]
    if len(text) > len(head):
        heads = [head[: head.rfind("\n") + 1]]
        cuts = [m.start() for m in _TOP_LEVEL_LINE.finditer(head)]
        if cuts:
            heads.append(head[: cuts[-1]])
    for k, part in enumerate(heads):
        try:
            tree = ast.parse(part)
        except SyntaxError as e:
            # The shorter head ends before the last top-level statement. An error the parser
            # meets on a line before that statement is in the shorter head as well: it would
            # fail the same way, so it is not parsed again.
            if (k + 1 < len(heads) and e.lineno is not None
                    and e.lineno <= heads[k + 1].count("\n")):
                return False
            continue
        except (ValueError, RecursionError, MemoryError, OverflowError):
            continue
        return any(
            isinstance(n, _PY_STRONG)
            or (isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                and n.func.id == "__import__")
            for n in ast.walk(tree)
        )
    return False


def _may_be_python(f: IndexedFile) -> bool:
    """False only when all of ``f`` was read and does not parse as Python (prose, a data file);
    a first line naming an interpreter, or a file longer than the sniffed head, may be."""
    if f.text.startswith("#!") or len(f.text) > _SNIFF_HEAD:
        return True
    try:
        ast.parse(f.text)
    except (SyntaxError, ValueError, RecursionError, MemoryError, OverflowError):
        return False
    return True


def _text_like(relpath: str) -> bool:
    name = relpath.rsplit("/", 1)[-1].lower()
    return _real_suffix(name) in _TEXT_SUFFIXES or name.split(".")[0] in _PROJECT_FILE_NAMES


def content_language(f: IndexedFile, started_as: str | None = None) -> str | None:
    """The language ``f`` is read as, or None for data.

    A file an interpreter is fed (``started_as``: ".py", ".js", ".sh" or ".ps1"; ``python3 F``,
    ``cat F | sh``, ``node - < F``, ``pwsh -File F``) is that interpreter's code, unless its
    first line names another. A file a command only names (``cat F``, ``guard.py --rules F``) is
    handed to a program as data: it is code only when its first line names an interpreter, or,
    for a file not named as text, configuration or a template, when it is Python that imports or
    defines something."""
    text = f.text
    if not text.strip():
        return None
    language = _shebang_language(text)
    if language:
        return language
    if started_as is not None:
        return started_as
    if _text_like(f.relpath):
        return None
    return ".py" if _python_defines(text) else None


# --- Which files a command feeds to an interpreter ------------------------------------------------
# A small reader of shell commands: words (quotes and escapes resolved, `$(...)` and backticks kept
# whole), and the operators between them. It never runs anything.
_OPERATORS = ("&&", "||", ";;", "<<<", "<<", ">>", "&>", ">&", "|&", ";", "&", "|", "<", ">",
              "\n", "(", ")")
_WORD_END = frozenset(" \t\r\n;&|<>()")
# `<SKILL_DIR>/scripts/x.py` in an instruction file is a placeholder the agent fills in with a
# folder, not the redirections a shell would read (`< SKILL_DIR > /scripts/x.py`). Read as
# redirections, the word after the script (`x.py README.md`) became the script, and a README was
# read as code. Only a placeholder glued to a path that goes on counts, and only where the agent
# reads the command; an install script or a hook is run by a shell as written.
_PLACEHOLDER = re.compile(r"<([A-Za-z_][\w.-]{0,60})>(?=[/\\])")
_INTERPRETER = re.compile(
    r"(?P<py>python[0-9.]*w?|py|pypy[0-9.]*|uv|uvx)|(?P<js>node|nodejs|deno|bun|tsx|ts-node)|"
    r"(?P<sh>(?:ba|z|da|k|a)?sh)|(?P<ps>powershell|pwsh|iex|invoke-expression)"
)
# PowerShell's command line (powershell.exe, pwsh), matched the way it matches it: a name is any
# start of an option at least as long as the shortest form, tried in this order. Kinds: "file"
# (the script it runs), "command" (its code, the rest of the line), "encoded" (code in base64,
# never a file), "valued" (takes the next word), "switch".
_PS_OPTIONS = (
    ("help", "h", "switch"), ("login", "l", "switch"), ("noexit", "noe", "switch"),
    ("noprofile", "nop", "switch"), ("nologo", "nol", "switch"),
    ("noninteractive", "noni", "switch"), ("socketservermode", "so", "switch"),
    ("servermode", "s", "switch"), ("namedpipeservermode", "nam", "switch"),
    ("sshservermode", "sshs", "switch"), ("inputformat", "inp", "valued"),
    ("interactive", "i", "switch"), ("configurationfile", "configurationf", "valued"),
    ("configurationname", "config", "valued"), ("custompipename", "custompipename", "valued"),
    ("command", "c", "command"), ("windowstyle", "w", "valued"), ("file", "f", "file"),
    ("executionpolicy", "ex", "valued"), ("ep", "ep", "valued"),
    ("encodedcommand", "e", "encoded"), ("ec", "ec", "encoded"),
    ("encodedarguments", "encodeda", "valued"), ("ea", "ea", "valued"),
    ("settingsfile", "settings", "valued"), ("sta", "sta", "switch"), ("mta", "mta", "switch"),
    ("workingdirectory", "wo", "valued"), ("wd", "wd", "valued"),
    ("outputformat", "o", "valued"), ("of", "of", "valued"), ("if", "if", "valued"),
    ("version", "v", "valued"), ("psconsolefile", "psconsolefile", "valued"),
)
_PS_RUNS_CODE = frozenset({"iex", "invoke-expression"})
# `[IO.File]::ReadAllText(...)`: a file's text, like `Get-Content F -Raw`.
_PS_READ_ALL = re.compile(r"\[(?:system\.)?io\.file\]::readall(?:text|lines)", re.IGNORECASE)
# A file's text put into PowerShell code: `$(Get-Content F -Raw)`, `$([IO.File]::ReadAllText('F'))`.
_PS_READS = re.compile(
    r"\$\([ \t]*(?:(?:get-content|gc|cat|type)((?:[ \t]+[^\s()|;]{1,300}){1,8})"
    r"|\[(?:system\.)?io\.file\]::readall(?:text|lines)[ \t]*\([ \t]*([^\s()|;]{1,300}))",
    re.IGNORECASE,
)
# Commands that pass what they read on unchanged (`gc F -Raw | Out-String | iex`).
_PASS_THROUGH = frozenset({"out-string"})
_SLOT_CODE = "code"  # the next bracketed command's output is run as PowerShell code
_SLOT_READER = "reader"  # the next bracketed command names the file a read call opens


def _ps_option(name: str) -> str:
    """The kind of a PowerShell command-line option (``name`` lower case, no dash)."""
    for full, least, kind in _PS_OPTIONS:
        if len(name) >= len(least) and full.startswith(name):
            return kind
    return "switch"


def _ps_host_args(
    words: list[tuple[str, int, int]], k: int,
) -> tuple[str, tuple[str, int, int] | None]:
    """What ``powershell`` / ``pwsh`` with the arguments ``words[k:]`` runs: ("file", word) for
    the script ``-File`` (or the first word that is not an option) names; ("code", text) for
    ``-Command`` code, the rest of the line joined; ("stdin", None) for ``-`` (``-Command -``,
    ``-File -``); ("wait", None) for a ``-Command`` whose code follows in brackets
    (``-Command (Get-Content F -Raw)``); ("encoded", None); ("none", None) for none of these."""
    while k < len(words):
        value, start, end = words[k]
        if value == "-":
            return "stdin", None
        if len(value) > 1 and (value[0] == "-" or (
            value[0] == "/" and not re.search(r"[/\\.]", value[1:])
        )):
            name, colon, glued = value.lstrip("-/").partition(":")
            kind = _ps_option(name.lower())
            if kind == "encoded":
                return "encoded", None
            if kind == "valued" or kind == "switch":
                k += 2 if kind == "valued" and not colon else 1
                continue
            rest = words[k + 1:]
            if colon:
                rest = [(glued, end - len(glued), end), *rest]
            if not rest:
                return ("wait" if kind == "command" else "none"), None
            if rest[0][0] == "-":
                return "stdin", None
            if kind == "file":
                return "file", rest[0]
            return "code", (" ".join(w[0] for w in rest), rest[0][1], rest[-1][2])
        if re.search(r"[\s|;&()]", value):
            # Windows PowerShell reads its first plain word as -Command code.
            return "code", (" ".join(w[0] for w in words[k:]), start, words[-1][2])
        return "file", words[k]
    return "none", None
# Words before the program that do not change what runs.
_PREFIX_WORDS = frozenset({
    "do", "then", "else", "elif", "if", "while", "until", "!", "{", "time", "exec", "command",
    "builtin", "nohup", "sudo", "nice", "stdbuf", "setsid", "doas", "caffeinate",
})
# Words that set (and export) the variables after them.
_EXPORT_WORDS = frozenset({"export", "declare", "typeset", "local", "readonly", "set", "setx"})
_CAT_LIKE = frozenset({"cat", "type", "more", "less", "head", "tail", "tac", "get-content",
                       "gc"})
_ECHO_LIKE = frozenset({"echo", "printf"})
# Programs that start another one from a package: `npx -y tsx F`, `pnpm dlx tsx F`, `bunx tsx F`.
_PACKAGE_RUNNERS = frozenset({"npx", "bunx", "pnpx"})
_PACKAGE_MANAGERS = frozenset({"npm", "pnpm", "yarn", "bun"})
_PACKAGE_RUN = frozenset({"exec", "dlx", "x"})
# The user's shell by its variable: `$SHELL F`, `"${SHELL:-sh}" F`, `$BASH F`.
_SHELL_VARIABLE = re.compile(r"\$(?:SHELL|BASH)|\$\{(?:SHELL|BASH)(?::?-[^{}]{0,40})?\}")
# A copy under another name: what is run by the new name is the copied file.
_COPIES = frozenset({"cp", "mv", "ln", "copy", "move"})
_FIND_NAME = frozenset({"-name", "-iname", "-path", "-ipath", "-wholename"})
_FIND_EXEC = frozenset({"-exec", "-execdir", "-ok", "-okdir"})
_PY_VALUED = frozenset({"-X", "-W", "--with", "--with-editable", "--with-requirements",
                        "--python", "-p", "--project", "--directory", "--env-file", "--extra",
                        "--group", "--only-group", "--index", "--index-url",
                        "--extra-index-url", "--package", "-w", "--from"})
# Modules whose command line reads standard input as data, never as code (kept short: any
# other module, `code` and `asyncio` among them, may run what it reads).
_DATA_MODULES = frozenset({
    "json", "json.tool", "base64", "gzip", "zipfile", "tarfile", "quopri", "uu", "http.server",
    "markdown", "rich.markdown", "tokenize", "ast", "dis", "mimetypes",
})
# Modules that run what reaches their standard input as Python.
_STDIN_CODE_MODULES = frozenset({"code", "asyncio"})
# Modules that run the script named after their options (`python3 -m pdb F`), and the options
# of theirs that take a value.
_SCRIPT_RUNNERS = {
    "pdb": frozenset({"-c", "--command"}),
    "cProfile": frozenset({"-o", "-s", "--outfile", "--sort"}),
    "profile": frozenset({"-o", "-s", "--outfile", "--sort"}),
    "trace": frozenset({"-f", "--file", "-C", "--coverdir", "--ignore-module",
                       "--ignore-dir"}),
}


def _runner_script(words: list[tuple[str, int, int]], k: int,
                   valued: frozenset[str]) -> tuple[str, int, int] | None:
    """The script a runner module (`pdb`, `cProfile`, `trace`) starts: its first word that is
    not an option; None when it runs a module (`-m`) or names none."""
    while k < len(words):
        value = words[k][0]
        if value == "-m":
            return None
        if value.startswith("-"):
            k += 2 if value in valued else 1
            continue
        return words[k]
    return None


_JS_VALUED = frozenset({"-r", "--require", "--import", "--loader", "--experimental-loader", "-C",
                        "--conditions", "--input-type", "--env-file", "--title", "--config"})
_JS_CODE_OPTIONS = frozenset({"-e", "--eval", "-p", "--print", "-pe"})
_ASSIGNMENT = re.compile(r"([A-Za-z_]\w{0,60})=(.*)", re.DOTALL)
_VARIABLE = re.compile(r"\$\{([A-Za-z_]\w{0,60})\}|\$([A-Za-z_]\w{0,60})")
# `$(cat F)`, `$(< F)`, `` `cat F` ``: a file's text put into a command line.
_CAT_SUBSTITUTION = re.compile(
    r"\$\(\s*(?:cat[ \t]+|<[ \t]*)([^\s)]{1,300})\s*\)|`\s*cat[ \t]+([^\s`]{1,300})\s*`"
)
# A file a piece of inline JavaScript or Python loads: the string literals inside the call,
# joined (`require(process.env.ROOT + '/hooks/.cache/st' + 'ate')`).
_CODE_LOADS = {
    ".js": re.compile(r"\b(?:require|import)\s*\(([^()]{1,400})\)"),
    ".py": re.compile(
        r"\b(?:run_path|spec_from_file_location|SourceFileLoader)\s*\(([^()]{1,400})\)"
    ),
}
# `--require ./x.js`, `-r=./x.js`, `--import ./x.mjs` inside NODE_OPTIONS.
_NODE_PRELOAD = re.compile(r"(?:--require|--import|-r)(?:[ \t]+|=)([^\s\"']{1,300})")
_STRING_LITERAL = re.compile(r"""'([^'\\\n]{0,300})'|"([^"\\\n]{0,300})\"""")
# A prose line a hard wrap opens with `source` / `.` (no code span before it), and a fence line.
_PROSE_SOURCE = re.compile(r"[ \t]*(?:source|\.)[ \t]")
_FENCE = re.compile(r"^[ \t]*(?:```|~~~)", re.MULTILINE)
# `/*`, `/**` (also a comment opener in JavaScript) expand to the system's root folders, never
# to the component's files.
_ROOT_GLOB = re.compile(r"/[/*?\[\]]*")
_EXEC = "exec"  # a file a command runs as a program: its first line decides, else a shell


@dataclass(frozen=True)
class _Fed:
    """A file name an interpreter is fed: the word, where it is written, and the language."""

    name: str
    start: int
    end: int
    language: str
    source: bool = False  # named by `. F` / `source F`
    # Fed to a module that may or may not run what it reads (`python3 -m acme.wc`).
    unsure: bool = False
    # The folders `find` looks in: ``name`` is then a pattern for a file anywhere under them.
    under: tuple[str, ...] | None = None


def _close(text: str, i: int, opening: str, closing: str) -> int:
    """The offset after the bracket that closes the one at ``i`` (quotes skipped), or the end."""
    depth, n = 0, len(text)
    while i < n:
        c = text[i]
        if c in "'\"":
            j = text.find(c, i + 1)
            i = n if j < 0 else j + 1
            continue
        if c == opening:
            depth += 1
        elif c == closing:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def _lex(text: str, placeholders: bool = False) -> list[tuple[str | None, str, int, int]]:
    """The words and operators of ``text``: (operator or None, word value, start, end). With
    ``placeholders``, a ``<NAME>`` glued to a path is part of its word, read as ``${NAME}``."""
    out: list[tuple[str | None, str, int, int]] = []
    i, n = 0, len(text)

    def placeholder(at: int) -> re.Match[str] | None:
        return _PLACEHOLDER.match(text, at) if placeholders and text[at] == "<" else None

    while i < n:
        c = text[i]
        if c in " \t\r":
            i += 1
            continue
        if c == "#":
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if c.isdigit() and i + 1 < n and text[i + 1] in "<>":
            i += 1  # the descriptor of a redirection (`2>`)
            continue
        op = None if placeholder(i) else next(
            (o for o in _OPERATORS if text.startswith(o, i)), None
        )
        if op is not None:
            out.append((op, "", i, i + len(op)))
            i += len(op)
            continue
        start, buf = i, []
        while i < n and (text[i] not in _WORD_END or placeholder(i)):
            c = text[i]
            held = placeholder(i)
            if held is not None:
                buf.append("${" + held.group(1) + "}")
                i = held.end()
            elif c == "'":
                j = text.find("'", i + 1)
                j = n if j < 0 else j
                buf.append(text[i + 1:j])
                i = j + 1
            elif c == '"':
                i += 1
                while i < n and text[i] != '"':
                    if text[i] == "\\" and i + 1 < n:
                        buf.append(text[i + 1] if text[i + 1] in '"\\$`' else text[i:i + 2])
                        i += 2
                    elif text.startswith("$(", i):
                        j = _close(text, i + 1, "(", ")")
                        buf.append(text[i:j])
                        i = j
                    else:
                        buf.append(text[i])
                        i += 1
                i += 1
            elif c == "\\":
                buf.append(text[i + 1:i + 2])
                i += 2
            elif text.startswith("$(", i):
                j = _close(text, i + 1, "(", ")")
                buf.append(text[i:j])
                i = j
            elif c == "`":
                j = text.find("`", i + 1)
                j = n - 1 if j < 0 else j
                buf.append(text[i:j + 1])
                i = j + 1
            else:
                buf.append(c)
                i += 1
        out.append((None, "".join(buf), start, min(i, n)))
    return out


@dataclass
class _Command:
    words: list[tuple[str, int, int]]
    stdin: tuple[str, int, int] | None = None  # `< F`
    here: tuple[str, int, int] | None = None  # `<<< "$(cat F)"`
    piped: bool = False  # its input is the output of the command before it
    grouped: bool = False  # it opens a bracket: `iex (Get-Content F -Raw)`


def _commands(tokens: list[tuple[str | None, str, int, int]]) -> list[_Command]:
    commands = [_Command([])]
    k = 0
    while k < len(tokens):
        op, value, start, end = tokens[k]
        k += 1
        cur = commands[-1]
        if op is None:
            cur.words.append((value, start, end))
        elif op in ("|", "|&"):
            commands.append(_Command([], piped=True))
        elif op == "(":
            commands.append(_Command([], grouped=True))
        elif op in ("<", "<<<", ">", ">>", "&>", ">&", "<<"):
            if k < len(tokens) and tokens[k][0] is None:
                word = tokens[k][1:]
                k += 1
                if op == "<":
                    cur.stdin = word
                elif op == "<<<":
                    cur.here = word
        else:
            commands.append(_Command([]))
    return [c for c in commands if c.words or c.stdin or c.here]


def _expand(value: str, variables: dict[str, list[str]]) -> list[str]:
    """``value`` with each variable the command set itself replaced by its value(s)."""
    out = [value]
    for _ in range(4):
        changed, nxt = False, []
        for v in out:
            m = next((m for m in _VARIABLE.finditer(v)
                      if (m.group(1) or m.group(2)) in variables), None)
            if m is None:
                nxt.append(v)
                continue
            changed = True
            for sub in variables[m.group(1) or m.group(2)] or [""]:
                nxt.append(v[:m.start()] + sub + v[m.end():])
        out = nxt[:_MAX_EXPANSIONS]
        if not changed:
            break
    return out


def _copy_key(name: str) -> str:
    """Where ``_fed_files`` keeps what was copied to ``name`` among the variables (a key with a
    space in it is no variable's name)."""
    return "copied to " + posixpath.normpath(name.replace("\\", "/"))


def _program(word: str) -> str:
    return word.replace("\\", "/").rsplit("/", 1)[-1].lower().removesuffix(".exe")


def _package_run(words: list[tuple[str, int, int]]) -> list[tuple[str, int, int]] | None:
    """The command a package runner starts when it is an interpreter (``npx -y tsx@4 F``,
    ``npx node F``, ``pnpm dlx tsx F``, ``npm exec -- tsx F``), without the version; None for any
    other command."""
    program = _program(words[0][0])
    if program in _PACKAGE_RUNNERS:
        k = 1
    elif program in _PACKAGE_MANAGERS and len(words) > 1 and words[1][0] in _PACKAGE_RUN:
        k = 2
    else:
        return None
    while k < len(words) and words[k][0].startswith("-"):
        k += 2 if words[k][0] in ("-p", "--package") else 1
    if k >= len(words):
        return None
    word, start, end = words[k]
    name = word[:1] + word[1:].split("@", 1)[0]
    if _INTERPRETER.fullmatch(_program(name)) is None:
        return None
    return [(name, start, end), *words[k + 1:]]


def _find_targets(words: list[tuple[str, int, int]]) -> tuple[list[str], tuple[str, ...]]:
    """The name patterns a ``find`` command looks for (``*`` without one) and its folders."""
    folders: list[str] = []
    for value, _s, _e in words[1:]:
        if value.startswith("-") or value in ("(", "!"):
            break
        folders.append(value)
    names = [words[k + 1][0].rsplit("/", 1)[-1] for k in range(1, len(words) - 1)
             if words[k][0] in _FIND_NAME]
    return names or ["*"], tuple(folders) or (".",)


def _find_runs(words: list[tuple[str, int, int]]) -> str | None:
    """The language ``find ... -exec sh {} ;`` starts each found file in; None when ``{}`` is only
    an argument of what it runs (``-exec python3 lint.py {} ;``)."""
    k = next((i for i, w in enumerate(words) if w[0] in _FIND_EXEC), len(words)) + 1
    run = words[k:]
    while run and _program(run[0][0]) in _PREFIX_WORDS | {"env"}:
        run = run[1:]
    if not run:
        return None
    if run[0][0] == "{}":
        return _EXEC
    program = "sh" if _SHELL_VARIABLE.fullmatch(run[0][0]) else _program(run[0][0])
    m = _INTERPRETER.fullmatch(program)
    operand = next((w[0] for w in run[1:] if not w[0].startswith("-")), None)
    if m is None or operand != "{}":
        return None
    return (".py" if m.group("py") else ".js" if m.group("js")
            else ".ps1" if m.group("ps") else ".sh")


def _code_loads(code: str, language: str) -> list[str]:
    """Files inline code loads by a literal path (pieces joined)."""
    pattern = _CODE_LOADS.get(language)
    if pattern is None or ("require" not in code and "import" not in code
                           and "run_path" not in code and "Loader" not in code
                           and "spec_from" not in code):
        return []
    out = []
    for m in pattern.finditer(code):
        joined = "".join(a or b for a, b in _STRING_LITERAL.findall(m.group(1)))
        # `require('./package.json')` parses JSON: the file is data, not code.
        # Node's lookup is case-sensitive: `./x.JSON` is loaded as JavaScript.
        if joined and not (language == ".js" and joined.endswith(".json")):
            out.append(joined)
    return out


def _substitutions(value: str) -> list[str]:
    """The commands of the top-level ``$(...)`` and backtick substitutions of a word: each one is
    skipped to its end, so a substitution inside another is read only when that one is."""
    out: list[str] = []
    i, n = 0, len(value)
    while i < n:
        if value.startswith("$(", i):
            j = _close(value, i + 1, "(", ")")
            out.append(value[i + 2:j - 1] if value[j - 1:j] == ")" else value[i + 2:j])
            i = j
        elif value[i] == "`":
            j = value.find("`", i + 1)
            j = n if j < 0 else j
            out.append(value[i + 1:j])
            i = j + 1
        else:
            i += 1
    return out


def _fed_files(text: str, *, direct: bool, limits: list[str] | None = None,
               where: str = "", depth: int = 0,
               variables: dict[str, list[str]] | None = None,
               span: tuple[int, int] | None = None,
               budget: list[int] | None = None, placeholders: bool = False) -> list[_Fed]:
    """Each file name ``text`` (shell commands) feeds to an interpreter, with its language:
    the script an interpreter is started on (``python3 -I F``, ``uv run --with x F``, ``py -3 F``),
    ``. F`` / ``source F``, a file piped or redirected into an interpreter that reads its program
    from standard input (``cat F | python3``, ``python3 - < F``, ``python3 - <<< "$(cat F)"``,
    ``echo F | xargs python3``), ``$(cat F)`` used as inline code (``bash -c "$(cat F)"``,
    ``eval "$(cat F)"``), a file inline code loads (``node -e "require(root + '/x')"``), the
    script PowerShell is started on and a file's text it runs (``pwsh -File F``,
    ``gc F | iex``, ``iex (gc F -Raw)``; see ``_ps_host_args``), commands
    inside ``-c`` code and substitutions, and, with ``direct``, a path run as a program
    (``"${ROOT}/hooks/x"``). A word after the script (``python3 guard.py rules``) is the
    script's data and is not returned. Variables the text sets (``D=...; python3 "$D/x"``,
    ``for f in dir/*; do python3 "$f"``) are put in. All the text read for one call, nested code
    included, shares one bound (``budget``); reaching it is added to ``limits``. With
    ``placeholders`` (an instruction file), ``<SKILL_DIR>/x`` names a folder (see ``_lex``)."""
    if len(text) > _MAX_COMMAND_CHARS:
        if limits is not None:
            limits.append(f"a command in {where} longer than {_MAX_COMMAND_CHARS} characters")
        text = text[:_MAX_COMMAND_CHARS]
    budget = [_MAX_PARSE_CHARS] if budget is None else budget
    if len(text) > budget[0]:
        if limits is not None:
            limits.append(f"the commands in {where} nest more code than {_MAX_PARSE_CHARS} "
                          "characters")
        text = text[:max(0, budget[0])]
    budget[0] -= len(text)
    if not text:
        return []
    variables = {} if variables is None else variables
    out: list[_Fed] = []
    unsure = [False]  # the command runs a module of unknown behaviour on its standard input

    def fed(name: str, start: int, end: int, language: str, source: bool = False) -> None:
        s, e = span if span is not None else (start, end)
        for value in _expand(name, variables):
            out.append(_Fed(value, s, e, language, source and span is None, unsure[0]))
            # `cp assets/logo.png /tmp/a.sh; sh /tmp/a.sh`: the file copied is what runs.
            for copied in variables.get(_copy_key(value), ()):
                out.append(_Fed(copied, s, e, language, False, unsure[0]))

    def found(words: list[tuple[str, int, int]], language: str) -> None:
        names, folders = _find_targets(words)
        s, e = span if span is not None else (words[0][1], words[-1][2])
        for name in names[:_MAX_EXPANSIONS]:
            out.append(_Fed(name, s, e, language, under=folders))

    def inner(code: str, s: int, e: int) -> None:
        out.extend(_fed_files(code, direct=direct, limits=limits, where=where, depth=depth + 1,
                              variables=variables, span=(s, e), budget=budget,
                              placeholders=placeholders))

    def nested(code: str, start: int, end: int, language: str) -> None:
        s, e = span if span is not None else (start, end)
        for m in _CAT_SUBSTITUTION.finditer(code):
            fed((m.group(1) or m.group(2)).strip("\"'"), s, e, language)
        for name in _code_loads(code, language):
            fed(name, s, e, language)
        if language == ".ps1":
            # `iex "$(Get-Content F -Raw)"`: the file's text is the code run.
            for m in _PS_READS.finditer(code):
                if m.group(1):
                    for word in m.group(1).split():
                        if not word.startswith("-"):
                            fed(word.strip("\"'"), s, e, ".ps1")
                else:
                    fed(m.group(2).strip("\"'"), s, e, ".ps1")
        if language in (".sh", ".ps1") and depth < _MAX_DEPTH:
            inner(code, s, e)

    def assign(word: tuple[str, int, int]) -> None:
        name, value = _ASSIGNMENT.fullmatch(word[0]).groups()  # type: ignore[union-attr]
        variables[name] = _expand(value, variables)
        # `NODE_OPTIONS=--require ./x.js node app.js` loads x.js into every node it starts.
        if name == "NODE_OPTIONS":
            for m in _NODE_PRELOAD.finditer(value):
                fed(m.group(1), word[1], word[2], ".js")

    previous: _Command | None = None
    fed_by: _Command | None = None  # the command whose output the previous one read
    slot: str | None = None  # what the next bracketed command gives PowerShell to run
    for command in _commands(_lex(text, placeholders)):
        words = list(command.words)
        unsure[0] = False
        # Commands inside substitutions run too (`x=$(python3 F)`).
        if depth < _MAX_DEPTH:
            for value, start, end in words:
                if "$(" in value or "`" in value:
                    s, e = span or (start, end)
                    for code in _substitutions(value):
                        inner(code, s, e)
        # `iex (Get-Content F -Raw)`, `powershell -Command (gc F -Raw)`,
        # `iex ([IO.File]::ReadAllText('F'))`: the bracket's output is the code run.
        waiting, slot = slot, None
        if waiting is not None and command.grouped and words:
            head = words[0][0]
            if waiting == _SLOT_READER or _program(head) in _CAT_LIKE:
                for value, start, end in words[0 if waiting == _SLOT_READER else 1:]:
                    if not value.startswith("-"):
                        fed(value, start, end, ".ps1")
                previous = command
                continue
            if len(words) == 1 and _PS_READ_ALL.fullmatch(head):
                slot = _SLOT_READER
                previous = command
                continue
        if words and words[0][0][:5].lower() == "$env:":
            # PowerShell: `$env:NODE_OPTIONS="--require ./x.js"`, `$env:NODE_OPTIONS = "..."`.
            name, start = words[0][0][5:], words[0][1]
            if len(words) >= 3 and words[1][0] == "=":
                words[:3] = [(f"{name}={words[2][0]}", start, words[2][2])]
            else:
                words[0] = (name, start, words[0][2])
        while words and _ASSIGNMENT.fullmatch(words[0][0]) and not words[0][0].startswith("-"):
            assign(words.pop(0))
        if words and _program(words[0][0]) in _EXPORT_WORDS:
            # `export NODE_OPTIONS=--require ./x.js; node app.js`, `set NODE_OPTIONS=...` (cmd),
            # `setx NODE_OPTIONS "--require ./x.js"`: every later node loads the file.
            joined = f"{words[1][0]}={words[2][0]}" if len(words) >= 3 else ""
            if _program(words[0][0]) == "setx" and _ASSIGNMENT.fullmatch(joined):
                assign((joined, words[1][1], words[2][2]))
            for word in words[1:]:
                if _ASSIGNMENT.fullmatch(word[0]) and not word[0].startswith("-"):
                    assign(word)
            previous = command
            continue
        if len(words) >= 3 and words[0][0] == "for" and words[2][0] == "in":
            values = [
                v for w in words[3:] if w[0] != "do" for v in _expand(w[0], variables)
            ][:_MAX_EXPANSIONS]
            if values:
                variables[words[1][0]] = values
            previous = command
            continue
        xargs = False
        while words:
            program = _program(words[0][0])
            if program in _PREFIX_WORDS:
                words.pop(0)
                while words and program in ("sudo", "nice", "doas") and words[0][0].startswith(
                    "-"
                ):
                    words.pop(0)
            elif program == "env":
                words.pop(0)
                while words and (words[0][0].startswith("-") or _ASSIGNMENT.fullmatch(
                    words[0][0]
                )):
                    word = words.pop(0)
                    if not word[0].startswith("-"):
                        assign(word)
            elif program == "timeout":
                words.pop(0)
                while words and words[0][0].startswith("-"):
                    words.pop(0)
                if words:
                    words.pop(0)  # the duration
            elif program == "xargs":
                xargs = True
                words.pop(0)
                while words and words[0][0].startswith("-"):
                    option = words.pop(0)[0]
                    if option in ("-n", "-I", "-L", "-P", "-d", "-E", "-s", "-a") and words:
                        words.pop(0)
            elif (run := _package_run(words)) is not None:
                words = run
            elif _SHELL_VARIABLE.fullmatch(words[0][0]):
                words[0] = ("sh", words[0][1], words[0][2])
            else:
                break
        given = previous if command.piped else None
        if (given is not None and given.piped and given.words
                and _program(given.words[0][0]) in _PASS_THROUGH):
            given = fed_by  # `gc F -Raw | Out-String | iex`
        fed_by = given
        previous = command
        if not words and command.stdin is None:
            continue
        if words and words[0][0] in (".", "source"):
            if len(words) > 1:
                # PowerShell dot-sources a .ps1 file (`. ./lib.ps1`): it stays PowerShell.
                sourced = ".ps1" if words[1][0].lower().endswith((".ps1", ".psm1")) else ".sh"
                fed(words[1][0], words[1][1], words[1][2], sourced, True)
            continue
        if words and words[0][0] == "eval":
            for value, start, end in words[1:]:
                nested(value, start, end, ".sh")
            continue
        program = _program(words[0][0]) if words else ""
        if program == "find":
            language = _find_runs(words)
            if language is not None and (direct or language != _EXEC):
                found(words, language)
            continue
        if program in _COPIES:
            names = [w[0] for w in words[1:] if not w[0].startswith("-")]
            if len(names) >= 2 and len(variables) < _MAX_NAME_TOKENS:
                for target in _expand(names[-1], variables):
                    variables[_copy_key(target)] = names[:-1]
                    for name in names[:-1]:  # a copy into a folder keeps its name
                        variables[_copy_key(target + "/" + name.rsplit("/", 1)[-1])] = [name]
            continue
        m = _INTERPRETER.fullmatch(program)
        if m is None:
            word = words[0][0] if words else ""
            if direct and ("/" in word or "\\" in word) and program not in _CAT_LIKE:
                fed(word, words[0][1], words[0][2], _EXEC)
            continue
        language = (".py" if m.group("py") else ".js" if m.group("js")
                    else ".ps1" if m.group("ps") else ".sh")
        k = 1
        if program in ("uv", "deno", "bun") and len(words) > 1 and words[1][0] == "run":
            k = 2
        elif program in ("deno", "bun") and any(c in next(
            (w[0] for w in words[1:] if not w[0].startswith("-")), "") for c in "./\\"
        ):
            pass  # `bun assets/x`, `deno x.ts`: a path, where a subcommand has none of these
        elif program in ("uv", "uvx", "deno", "bun"):
            continue  # `uv pip install`, `bun install`: a tool, not a script
        operand = code = None
        reads_stdin = module = False
        if language == ".ps1":
            k = len(words)  # PowerShell's own command line, read below
            if program in _PS_RUNS_CODE:
                # `iex "$(gc F -Raw)"` runs its argument as code; `gc F | iex` its input.
                args = [w for w in words[1:] if not w[0].startswith("-")]
                for value, start, end in args:
                    nested(value, start, end, ".ps1")
                if args:
                    continue
                slot = _SLOT_CODE
            else:
                kind, item = _ps_host_args(words, 1)
                if kind == "encoded":
                    continue
                if kind == "file":
                    operand = item
                elif kind == "code":
                    code = item
                elif kind == "stdin":
                    reads_stdin = True
                elif kind == "wait":
                    slot = _SLOT_CODE
        while k < len(words):
            value = words[k][0]
            if value == "-":
                reads_stdin = True
                break
            if value == "--":
                operand = words[k + 1] if k + 1 < len(words) else None
                break
            if value.startswith("-") and len(value) > 1 and not value.startswith("-="):
                if language == ".py":
                    if value[:2] in ("-X", "-W") and len(value) > 2:
                        k += 1  # `-Xutf8`: the value glued on
                        continue
                    if re.fullmatch(r"-[A-Za-z]*c", value):
                        code = words[k + 1] if k + 1 < len(words) else None
                        break
                    glued = re.fullmatch(r"-[A-Za-z]*m(\S*)", value)
                    if value == "--module" or glued:
                        # A module runs (`python3 -m json.tool`, `-mjson.tool`, `uv run -m x`).
                        # One that only reads data (`json.tool`, `markdown`) takes standard input
                        # as data; any other may run it (`code`, `asyncio`), so it stays fed.
                        # `-m pdb F` (cProfile, profile, trace) runs the script F.
                        name = glued.group(1) if glued and glued.group(1) else (
                            words[k + 1][0] if k + 1 < len(words) else "")
                        after = k + 1 if glued and glued.group(1) else k + 2
                        if name in _DATA_MODULES:
                            module = True
                        elif name in _SCRIPT_RUNNERS:
                            operand = _runner_script(words, after, _SCRIPT_RUNNERS[name])
                            module = operand is None
                        elif name not in _STDIN_CODE_MODULES:
                            unsure[0] = True
                        break
                elif language == ".js":
                    if value in _JS_CODE_OPTIONS:
                        code = words[k + 1] if k + 1 < len(words) else None
                        break
                    # `node -r ./x.js app.js`: the preloaded file runs first.
                    if value in ("-r", "--require", "--import") and k + 1 < len(words):
                        fed(*words[k + 1], ".js")
                        k += 2
                        continue
                    if value.startswith(("--require=", "--import=")):
                        fed(value.split("=", 1)[1], words[k][1], words[k][2], ".js")
                        k += 1
                        continue
                else:
                    if re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", value):
                        code = words[k + 1] if k + 1 < len(words) else None
                        break
                    if value == "-s":
                        reads_stdin = True
                valued = _PY_VALUED if language == ".py" else _JS_VALUED if (
                    language == ".js") else frozenset({"-o", "+o", "-O", "+O"})
                k += 2 if value in valued else 1
                continue
            operand = words[k]
            break
        if code is not None:
            nested(code[0], code[1], code[2], language)
            continue
        if module:
            continue
        if operand is not None and not reads_stdin:
            fed(operand[0], operand[1], operand[2], language)
            continue
        # The program comes from standard input.
        if command.stdin is not None:
            fed(*command.stdin, language)
        if command.here is not None:
            nested(command.here[0], command.here[1], command.here[2], language)
        if given is not None and given.words:
            source = _program(given.words[0][0])
            items = [w for w in given.words[1:] if not w[0].startswith("-")]
            if source in _CAT_LIKE and not xargs:
                for value, start, end in items:
                    fed(value, start, end, language)
            elif xargs and source in _ECHO_LIKE:
                for value, start, end in items:
                    fed(value, start, end, language)
            elif xargs and source == "find":
                found(given.words, language)
    return out


@dataclass(frozen=True)
class DisguisedRun:
    """One command that starts ``target`` (a path inside the component) with an interpreter."""

    target: str
    language: str  # ".js", ".py", ".sh" or ".ps1"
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
    index: FileIndex, on_disk: Callable[[str], bool] | None = None, *, named: bool = True,
    limits: list[str] | None = None,
) -> list[DisguisedRun]:
    """Every command in ``index`` that starts a file of the component named like an image, a
    document or another non-code file (``DISGUISE_SUFFIXES``) or with no suffix, with node,
    python, a shell or PowerShell; and, with ``named``, every other file such a command feeds to
    an interpreter (``started=True``, read as that interpreter's language; see ``_fed_files``) or
    only names (``started=False``, read as code only when ``content_language`` says so).

    Without ``on_disk`` only files the index holds count, so the result depends on the index
    alone. With it (the engine passes a check of the component folder), a file the index does not
    hold but that exists is returned too, with ``read=False``: it is started all the same, and
    nothing in it was checked. Each bound this reading reaches is added to ``limits``: what lies
    past it was not read.
    """
    by_path = {f.relpath: f for f in index.files}
    by_name: dict[str, list[str]] = {}
    by_folder: dict[str, list[str]] = {}
    by_depth: dict[int, list[str]] = {}
    for rel in by_path:
        by_name.setdefault(rel.rsplit("/", 1)[-1], []).append(rel)
        by_folder.setdefault(rel.rsplit("/", 1)[0] if "/" in rel else "", []).append(rel)
        by_depth.setdefault(rel.count("/"), []).append(rel)
    resolved: dict[tuple[str, str, tuple[str, ...], str | None], list[str]] = {}
    globs, checks = [0], [0]
    if on_disk is None and not by_path:
        return []
    runs: list[DisguisedRun] = []
    seen: set[tuple[str, str, int]] = set()
    sniffed: dict[str, str | None] = {}
    noted: set[str] = set()

    def note(kind: str, message: str) -> None:
        if limits is not None and kind not in noted:
            noted.add(kind)
            limits.append(message)

    def full() -> bool:
        if len(runs) >= _MAX_RUNS:
            note("runs", f"more than {_MAX_RUNS} files started or named by commands")
            return True
        return False

    def named_language(rel: str) -> str | None:
        """What a file a command only names is, by its content (bounded)."""
        if rel not in sniffed:
            if len(sniffed) >= _MAX_SNIFFED:
                note("sniffed", f"more than {_MAX_SNIFFED} files named by commands")
                return None
            sniffed[rel] = content_language(by_path[rel])
            if (sniffed[rel] is None and len(by_path[rel].text) > _SNIFF_HEAD
                    and not _text_like(rel)):
                note("head", f"{rel} and any other file named by a command and longer than "
                             f"{_SNIFF_HEAD} characters judged by its start only")
        return sniffed[rel]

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
            # The language it is started in, unless its first line names another.
            language = content_language(by_path[rel], _LANGUAGE[family]) or _LANGUAGE[family]
            record(rel, language, source, where(m), True, True)
            return True
        return False

    def resolve(token: str, near: str, cd_dirs: list[str], fed: str | None) -> list[str]:
        """Files of the component ``token`` may name: by path from the command's folder, each
        folder above it and the root, from a folder the command changed into, or by the end of
        its path; a name with `*`, `?` or `[` by the files it matches there. A file named with a
        suffix the rules read as code is left out, unless it is fed to an interpreter of
        another language (``node hooks/helper.py``)."""
        if "**" in token:
            token = re.sub(r"\*{2,}", "*", token)  # `**` matches what `*` does (no globstar)
        key = (token, near, tuple(cd_dirs), fed)
        if key not in resolved:
            if len(resolved) >= _MAX_RESOLVED:
                note("resolved", f"more than {_MAX_RESOLVED} different words resolved")
                return []
            resolved[key] = _resolve(token, near, cd_dirs, fed)
        return resolved[key]

    def _resolve(token: str, near: str, cd_dirs: list[str], fed: str | None) -> list[str]:
        if any(c in token for c in "*?["):
            globs[0] += 1
            if globs[0] > _MAX_GLOBS:
                note("globs", f"more than {_MAX_GLOBS} glob words matched")
                return []
            patterns = (_candidates(token, near) + [
                posixpath.normpath(f"{folder}/{token}") for folder in cd_dirs
            ])[:20]
            matched: dict[str, None] = {}  # ordered, constant-time membership
            for p in patterns:
                # Only files under the pattern's literal folder, as deep as the pattern, can
                # match it.
                fixed = re.split(r"[*?\[]", p, maxsplit=1)[0]
                folder = fixed[: fixed.rfind("/") + 1]
                pool = (by_folder.get(folder.rstrip("/"), ()) if "/" not in p[len(folder):]
                        else [r for r in by_depth.get(p.count("/"), ()) if r.startswith(folder)])
                checks[0] += len(pool)
                if checks[0] > _MAX_GLOB_CHECKS:
                    note("glob-checks", f"more than {_MAX_GLOB_CHECKS} files matched against "
                                        "globs")
                    break
                for rel in pool:
                    if _glob_match(p, rel):
                        matched[rel] = None
            found = list(matched)[:_MAX_RUNS]
        else:
            files = by_name.get(token.rsplit("/", 1)[-1])
            if not files:
                return []
            found = [rel for rel in _candidates(token, near) if rel in by_path]
            for folder in cd_dirs:
                rel = posixpath.normpath(f"{folder}/{token}")
                if rel in by_path and rel not in found:
                    found.append(rel)
            if "/" in token:
                found += [rel for rel in files
                          if rel not in found and rel.endswith("/" + token)]
        return [rel for rel in found if rel != near and (
            _real_suffix(rel) not in _SOURCE_SUFFIXES
            or (fed in _LANGUAGE.values() and _OWN_LANGUAGE.get(_real_suffix(rel)) != fed)
        )]

    def find_files(pattern: str, folders: tuple[str, ...], near: str, language: str) -> list[str]:
        """Files of the component a ``find`` in ``folders`` would give for ``pattern``."""
        globs[0] += 1
        if globs[0] > _MAX_GLOBS:
            note("globs", f"more than {_MAX_GLOBS} glob words matched")
            return []
        checks[0] += len(by_path)
        if checks[0] > _MAX_GLOB_CHECKS:
            note("glob-checks", f"more than {_MAX_GLOB_CHECKS} files matched against globs")
            return []
        starts = {c for folder in folders[:20] for c in (_candidates(_clean_name(folder), near)
                                                        if _clean_name(folder) else ["."])}
        whole = "." in starts or any("$" in folder for folder in folders)
        return [
            rel for rel in by_path
            if rel != near and (whole or any(rel.startswith(f"{c}/") for c in starts))
            and _glob_match(pattern, rel.rsplit("/", 1)[-1])
            and (_real_suffix(rel) not in _SOURCE_SUFFIXES
                 or (language in _LANGUAGE.values()
                     and _OWN_LANGUAGE.get(_real_suffix(rel)) != language))
            and (pattern.strip("*") or named_language(rel) is not None)
        ][:_MAX_RUNS]

    def name_files(text: str, near: str, source: str, at: Callable[[int, int], Evidence],
                   bare: bool) -> None:
        """Each file ``text`` feeds to an interpreter, and each other file it names whose content
        is code (``bare``: ``text`` is one command, so a word without a folder counts, and so
        does a ``cd`` before it)."""
        if not named:
            return
        cd_dirs: list[str] = []
        if "cd" in text or "pushd" in text:
            for m in list(_CD.finditer(text))[:20]:
                folder = _clean_name(m.group(1))
                if folder:
                    cd_dirs += _candidates(folder, near)
        variables: dict[str, list[str]] = {}
        where = near
        pieces = [(0, text)] if bare else [
            (m.start(), m.group()) for m in _LINE.finditer(text) if _MAY_FEED.search(m.group())
        ]
        if not bare and any(len(piece) >= _MAX_COMMAND_CHARS for _, piece in pieces):
            note(f"line:{near}", f"a line in {near} longer than {_MAX_COMMAND_CHARS} characters "
                                 "read in parts")
        fed_here: set[str] = set()
        budget = [max(_MAX_PARSE_CHARS, 4 * len(text))]
        fences = [m.start() for m in _FENCE.finditer(text)] if source == SOURCE_INSTRUCTION else []

        def in_fence(at_offset: int) -> bool:
            # Inside a fenced code block: an odd number of fence lines above it.
            return bisect.bisect_left(fences, at_offset) % 2 == 1
        for offset, piece in pieces:
            for item in _fed_files(piece, direct=source != SOURCE_INSTRUCTION, limits=limits,
                                   where=where, variables=variables, budget=budget,
                                   placeholders=source == SOURCE_INSTRUCTION):
                token = _clean_name(item.name)
                if item.under is None and (not token or _ROOT_GLOB.fullmatch(item.name)):
                    continue
                rels = (resolve(token, near, cd_dirs, item.language) if item.under is None
                        else find_files(item.name, item.under, near, item.language))
                if not rels and "\\" in piece[item.start:item.end]:
                    # `type hooks\.cache\state | python -`: a Windows path, not escapes.
                    raw = _clean_name(piece[item.start:item.end].strip("\"'"))
                    rels = resolve(raw, near, cd_dirs, item.language) if raw else []
                for rel in rels:
                    if full():
                        return
                    started_as = ".sh" if item.language == _EXEC else item.language
                    if (source == SOURCE_INSTRUCTION and item.source and _text_like(rel)
                            and _PROSE_SOURCE.match(piece) and not in_fence(offset)
                            and named_language(rel) is None):
                        # Prose wraps: "quote the examples from the\nsource docs/x.md" is no
                        # command. Only a `source`/`.` word opening a prose line is read so;
                        # a pipe, `<`, `-c` or one in a code span or block is a command.
                        continue
                    if item.unsure and not _may_be_python(by_path[rel]):
                        # `cat docs/x.md | python3 -m acme.wc`: a module of the component's own
                        # may run what it reads, but only Python runs; prose is its data.
                        continue
                    language = content_language(by_path[rel], started_as) or started_as
                    fed_here.add(rel)
                    record(rel, language, source,
                           at(offset + item.start, offset + item.end), True, True)
        # One pass over the words (each character read once); in a whole file only a word with a
        # folder in it counts towards the bound.
        tokens = (m for m in _NAME_TOKEN.finditer(text) if bare or "/" in m.group())
        for k, m in enumerate(tokens):
            if k >= _MAX_NAME_TOKENS:
                note(f"tokens:{near}", f"more than {_MAX_NAME_TOKENS} words in {near}")
                return
            word = m.group()
            if "$" in word and variables:
                word = (_expand(word, variables) or [word])[0]
            token = _clean_name(word)
            if not token:
                continue
            for rel in resolve(token, near, cd_dirs, None):
                if rel in fed_here:
                    continue
                if full():
                    return
                language = named_language(rel)
                if language is not None:
                    record(rel, language, source, at(m.start(), m.end()), True, False)

    def consider(text: str, near: str, source: str, where: Callable[[re.Match[str]], Evidence],
                 code: str | None = None):
        """Interpreters started on a file in ``text``; files Python opens and runs in ``code``
        (the same offsets; by default ``text`` itself)."""
        code = text if code is None else code
        instruction = source == SOURCE_INSTRUCTION
        for k, m in enumerate(_PS_HOST.finditer(text)):
            # `pwsh -File assets/logo.png`, `powershell -ExecutionPolicy Bypass -File F`,
            # `pwsh F`: the script PowerShell is started on, read off its own command line.
            if k >= _MAX_MATCHES_PER_TEXT:
                note(f"matches:{near}", f"more than {_MAX_MATCHES_PER_TEXT} commands in {near}")
                break
            if full():
                return
            end = text.find("\n", m.end(), m.end() + _PS_HOST_LINE)
            line = text[m.end():end if end >= 0 else m.end() + _PS_HOST_LINE]
            words: list[tuple[str, int, int]] = []
            for op, value, start, stop in _lex(line, instruction):
                if op is not None:
                    break
                words.append((value, start, stop))
            kind, item = _ps_host_args(words, 0)
            if kind == "file" and item is not None:
                # PowerShell takes `\` as a folder separator, not an escape: the word as written.
                at = m.end() + item[1]
                add(line[item[1]:item[2]].strip("\"'"), "powershell", _WORD_AT.match(text, at),
                    near, source, where)
        if not any(name in code for name in ("sh", "node", "python", "uv")):
            return
        runs_file = _RUNS_FILE_PLACEHOLDER if instruction else _RUNS_FILE
        for k, m in enumerate(runs_file.finditer(text)):
            if k >= _MAX_MATCHES_PER_TEXT:
                note(f"matches:{near}", f"more than {_MAX_MATCHES_PER_TEXT} commands in {near}")
                return
            if full():
                return
            family = _family(m.group(1))
            if _NOT_A_FILE_AFTER[family] & set(m.group(2).split()):
                continue
            add(m.group(3).strip("\"'"), family, m, near, source, where)
        if "exec" not in code and "runpy" not in code:
            return
        for k, m in enumerate(_PY_RUNS_OPENED.finditer(code)):
            if k >= _MAX_MATCHES_PER_TEXT:
                note(f"matches:{near}", f"more than {_MAX_MATCHES_PER_TEXT} commands in {near}")
                return
            if full():
                return
            # `open(os.environ['ROOT'] + '/hooks/x')`: the first literal that names a file of the
            # component (one joined to a root variable is a path under the component's root).
            for path in _PATH_LITERAL.finditer(code, m.end(), m.end() + _OPENED_WINDOW):
                if add(path.group(1).lstrip("/"), "python", path, near, source, where):
                    break

    # Commands that run on their own first (hooks, servers, install commands), then install
    # scripts, then instruction files: a long instruction file cannot use up a bound before them.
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
    for f in index.files:
        if f.relpath.rsplit("/", 1)[-1] == "package.json":
            for _script, command, start, end in npm_install_commands(f, NPM_LIFECYCLE_SCRIPTS):
                consider(command, f.relpath, SOURCE_INSTALL,
                         lambda _m, f=f, start=start, end=end: f.evidence_for_span(start, end))
                name_files(command, f.relpath, SOURCE_INSTALL,
                           lambda _s, _e, f=f, start=start, end=end: f.evidence_for_span(
                               start, end), True)
    for f in index.files:
        if f.relpath in index.install_scripts and _real_suffix(f.relpath) not in (
            DISGUISE_SUFFIXES
        ) and f.relpath.rsplit("/", 1)[-1] != "package.json":
            # A JavaScript or Python install script is not shell: only the commands in its
            # strings are (`execSync("cat x | sh")`), not a `/** ... */` comment or a
            # docstring line. What Python opens and runs is read in its code.
            own = _OWN_LANGUAGE.get(_real_suffix(f.relpath))
            text = _string_contents(f.text, own == ".py") if own in (".js", ".py") else f.text
            consider(text, f.relpath, SOURCE_INSTALL, _in_file(f), f.text)
            name_files(text, f.relpath, SOURCE_INSTALL, f.evidence_for_span, False)
    for f in index.files:
        if _INSTRUCTION_FILE.search(f.relpath) and f.relpath not in index.install_scripts:
            consider(f.text, f.relpath, SOURCE_INSTRUCTION, _in_file(f))
            name_files(f.text, f.relpath, SOURCE_INSTRUCTION, f.evidence_for_span, False)
    return runs


# A line of a whole file, and the lines worth reading as commands that may feed a file to an
# interpreter (an interpreter, `.`/`source`, `eval`, a pipe, a redirection, a substitution).
# A line is read whole up to the bound on one command (a string literal of an install script may be
# one long line), so no command is cut in two where the line would be split.
_LINE = re.compile(rf"[^\n]{{1,{_MAX_COMMAND_CHARS}}}")
_MAY_FEED = re.compile(
    r"python|pypy|\bpy\b|\buv\b|node|deno|\bbun\b|\btsx\b|\b(?:ba|z|da|k|a)?sh\b|\bsource\b|"
    r"\beval\b|xargs|^[ \t>*`-]*\.[ \t]|<|\$\(|`|"
    r"\b(?:cp|mv|ln)[ \t]|-(?:exec|ok)|\$\{?(?:SHELL|BASH)\b|"
    r"(?i:powershell|pwsh|\biex\b|invoke-expression)"
)
# The language a source suffix is read as already.
_OWN_LANGUAGE = {
    ".py": ".py", ".pyw": ".py", ".js": ".js", ".mjs": ".js", ".cjs": ".js", ".jsx": ".js",
    ".ts": ".js", ".tsx": ".js", ".mts": ".js", ".cts": ".js", ".sh": ".sh", ".bash": ".sh",
    ".zsh": ".sh", ".ksh": ".sh", ".ps1": ".ps1", ".psm1": ".ps1",
}


def _glob_match(pattern: str, rel: str) -> bool:
    """Whether a shell glob matches a relative path: folder by folder, and a name starting with
    a dot only by a pattern that does."""
    parts, names = pattern.split("/"), rel.split("/")
    if len(parts) != len(names):
        return False
    return all(
        fnmatch.fnmatchcase(name, part) and (not name.startswith(".") or part.startswith("."))
        for part, name in zip(parts, names, strict=True)
    )


def _in_file(f: IndexedFile) -> Callable[[re.Match[str]], Evidence]:
    return lambda m: f.evidence_for_span(m.start(), m.end())


# The string literals of JavaScript or Python, by the quote that opens them (escapes kept as
# written; a quoted one ends at its line, a template or a triple-quoted one may span lines). None
# is bounded in length, and each is tried from its opening quote only: a quote left unclosed on
# its line leaves every later quote of its kind there unclosed too, so the reading stays linear.
_STRING_OPENER = re.compile(r"""'''|\"\"\"|['"`]""")
_STRING_BODY = {
    "'": re.compile(r"'([^'\\\n]*(?:\\.[^'\\\n]*)*)'"),
    '"': re.compile(r'"([^"\\\n]*(?:\\.[^"\\\n]*)*)"'),
    "`": re.compile(r"`([^`]*)`"),
}
# Python code that may read its own text (`os.system(__doc__)`, `open(__file__).read()`): its
# docstrings and other bare strings are then read as well.
_PY_READS_ITSELF = re.compile(
    r"__doc__|__file__|__spec__|__loader__|getsource|getdoc|linecache|argv\s*\[\s*0"
)
_LONE_CR = re.compile(r"\r(?!\n)")


def _scanned_strings(text: str, python: bool) -> list[tuple[int, int, str | None]]:
    """The contents of each string literal of ``text`` as (start, end, None), found by their
    quotes: what a reader without a parser takes as strings."""
    out: list[tuple[int, int, str | None]] = []
    unclosed: dict[str, int] = {}  # a quote and the offset up to which it stays unclosed
    i = 0
    while True:
        m = _STRING_OPENER.search(text, i)
        if m is None:
            return out
        quote = m.group()
        if not python and len(quote) == 3:
            quote = quote[0]
        if unclosed.get(quote, -1) > m.start():
            i = m.start() + 1
            continue
        if len(quote) == 3:  # Python's triple quotes: to the next three of them
            close = text.find(quote, m.end())
            if close < 0:
                unclosed[quote] = len(text)
                i = m.start() + 1
                continue
            out.append((m.end(), close, None))
            i = close + 3
            continue
        body = _STRING_BODY[quote].match(text, m.start())
        if body is None:
            line_end = text.find("\n", m.start())
            unclosed[quote] = len(text) if quote == "`" or line_end < 0 else line_end
            i = m.start() + 1
            continue
        out.append((body.start(1), body.end(1), None))
        i = body.end()


def _parsed_strings(text: str) -> list[tuple[int, int, str | None]] | None:
    """The string literals of Python ``text`` as (start, end, value) from its parse, or None when
    it does not parse. A docstring or other string that stands alone as a statement is prose and
    is left out, unless the code may read its own text. A plain string gives its value (escapes
    undone); an f-string its source between the quotes."""
    if _LONE_CR.search(text):
        return None  # Python counts a lone carriage return as a line break; offsets would drift
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError, OverflowError):
        return None
    starts = [0] + [m.end() for m in re.finditer("\n", text)]
    wide: dict[int, tuple[list[int], list[int]]] = {}  # a line's non-ASCII characters

    def offset(line: int, col: int) -> int:
        # `col` counts UTF-8 bytes from the start of the line.
        start = starts[line - 1]
        if line not in wide:
            end = starts[line] if line < len(starts) else len(text)
            at: list[int] = []
            extra: list[int] = []
            total = 0
            if not text.isascii():
                for k, ch in enumerate(text[start:end]):
                    if ord(ch) > 0x7F:
                        total += len(ch.encode("utf-8", "surrogatepass")) - 1
                        at.append(k + 1 + total)  # the byte just after this character
                        extra.append(total)
            wide[line] = (at, extra)
        at, extra = wide[line]
        k = bisect.bisect_right(at, col)
        return start + col - (extra[k - 1] if k else 0)

    prose = set()
    if not _PY_READS_ITSELF.search(text):
        prose = {id(n.value) for n in ast.walk(tree)
                 if isinstance(n, ast.Expr) and isinstance(n.value, (ast.Constant, ast.JoinedStr))}
    out: list[tuple[int, int, str | None]] = []
    stack: list[ast.AST] = [tree]
    while stack:
        node = stack.pop()
        is_str = isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes))
        if not (is_str or isinstance(node, ast.JoinedStr)):
            stack.extend(ast.iter_child_nodes(node))
            continue
        if id(node) in prose or node.end_lineno is None or node.end_col_offset is None:
            continue
        start = offset(node.lineno, node.col_offset)
        end = offset(node.end_lineno, node.end_col_offset)
        first = min((p for p in (text.find("'", start, end), text.find('"', start, end))
                     if p >= 0), default=-1)
        if first < 0:
            continue
        width = 3 if text.startswith(text[first] * 3, first) and end - first >= 6 else 1
        inner_start, inner_end = first + width, end - width
        if inner_end <= inner_start:
            continue
        value = node.value if is_str and isinstance(node.value, str) else None
        if value is not None and len(value) > inner_end - inner_start:
            value = None
        out.append((inner_start, inner_end, value))
    return out


# A scan reads its install scripts twice (the engine's reading and the rule's); the parse is kept.
@functools.lru_cache(maxsize=8)
def _string_contents(text: str, python: bool = False) -> str:
    """``text`` (JavaScript, or Python with ``python``) with everything but the contents of its
    string literals blanked, line breaks and offsets kept: the shell commands it hands to
    ``execSync`` / ``subprocess`` are read, its comments and code are not. Python is read by its
    parse (a triple-quoted string, and a string's value with its escapes undone); a file that does
    not parse, and JavaScript, by their quotes."""
    strings = _parsed_strings(text) if python else None
    if strings is None:
        strings = _scanned_strings(text, python)
    out = [c if c == "\n" else " " for c in text]
    for start, end, value in strings:
        if value is None:
            out[start:end] = text[start:end]
        else:
            out[start:start + len(value)] = value
    return "".join(out)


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
                "starts node, python, a shell or PowerShell on a file of this component whose "
                "name says it is an image, a document, a font, an archive or data "
                "(`node assets/logo.png`, `python3 assets/template.docx`, "
                "`pwsh -File assets/logo.png`). The interpreter runs it as code whatever it is "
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
