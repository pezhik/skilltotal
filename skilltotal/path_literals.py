"""The file paths a program writes in its own strings, and what it does with each one.

A file is not only loaded by ``import`` and ``require``. A program names it in a string and hands
the string to something that runs it (``subprocess.run([sys.executable, "examples/tool.py"])``,
``fork(path.join(__dirname, "examples", "x.js"))``, ``import_module("examples.tool")``) or that
reads it (``open(os.path.join(HERE, "fixtures", "answers.yaml"))``). This module reads such strings,
joins the pieces of a path built from several, and answers which files of the component they name
and which calls they are handed to, directly or through a variable.

Text only: nothing is run, and nothing outside the index is looked up.
"""

from __future__ import annotations

import posixpath
import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from functools import cached_property
from itertools import islice

from skilltotal.file_index import FileIndex, IndexedFile

_STRING = re.compile(r"""(["'`])([^"'`\n]{1,300})\1""")
# What may stand between two pieces of one path: `"a", "b"` in a join, `"a" / "b"`, `"a" + "/b"`,
# `Path("a") / "b"`, `Path("a").joinpath("b")`.
_GAP = re.compile(r"\)?\s{0,40}(?:(?P<op>[,/+])|\.\s{0,4}joinpath\s{0,4}\()\s{0,40}[rfbu]?")
# After a string: something is added to its end.
_ADDED_TO = re.compile(r"\s{0,40}\+")
# One of the values a TypeScript type allows: `mode: "test" | "run"`.
_ALTERNATIVE = re.compile(r"([\"'])[^\"'`\n]{1,300}\1\s{0,40}\|(?!\|)")
_MAX_PIECES = 8
# The calls whose arguments, one after another, are the parts of a single path.
_JOIN_CALLS = frozenset({"join", "resolve", "joinpath", "Path", "PurePath", "normalize"})
# A program names a few files; this only bounds a file that is one long list of strings.
_MAX_STRINGS = 20_000

# Calls that run the file, the module or the text they are given.
LOAD_CALLS = frozenset({
    "require", "import", "importScripts", "import_module", "__import__", "run_path", "run_module",
    "spec_from_file_location", "SourceFileLoader", "load_source", "load_module", "exec_module",
    "execfile", "exec", "eval", "compile", "Function", "runInThisContext", "runInNewContext",
    "runInContext", "Script",
})
START_CALLS = LOAD_CALLS | frozenset({
    "spawn", "spawnSync", "fork", "execSync", "execFile", "execFileSync", "execa", "execaSync",
    "Worker", "run", "call", "check_call", "check_output", "Popen", "system", "popen", "startfile",
    "spawnv", "spawnl", "spawnvp", "spawnlp", "execv", "execve", "execvp", "execl", "execlp",
    "getoutput", "getstatusoutput", "create_subprocess_exec", "create_subprocess_shell",
})
# Calls that list a folder, and calls that read a file.
LIST_CALLS = frozenset({
    "readdir", "readdirSync", "listdir", "scandir", "iterdir", "glob", "iglob", "rglob", "globSync",
    "walk",
})
READ_CALLS = LIST_CALLS | frozenset({
    "open", "openSync", "read_text", "read_bytes", "read_csv", "read_json", "load", "safe_load",
    "open_text", "open_binary", "readFile", "readFileSync", "readJson", "readJsonSync", "readJSON",
    "createReadStream", "require", "import", "file",
})
_CODE_SUFFIXES = (".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".py", ".json")
# `re.compile("examples/x")` and `pattern.exec(text)` match text; `compile` and `exec` run it.
_CALLEE = re.compile(r"(re(?:gex)?\.compile|[A-Za-z_$][\w$]{0,60})\s{0,4}$")
# In JavaScript `exec` is also the method of a regular expression: `/^v(\d+)/.exec(line)`, or
# `VERSION.exec(line)` where the only thing VERSION is ever given is a pattern.
_PATTERN_LITERAL = re.compile(
    r"(?:^|[=(,:;!&|?{}\[]|\breturn)\s{0,20}"
    r"/(?![/*])(?:[^/\\\[\n]|\\.|\[(?:[^\]\\\n]|\\.){0,200}\]){1,300}/[a-z]{0,8}\.$"
)
_GIVEN_PATTERN = re.compile(
    r"(?<![\w$.])([A-Za-z_$][\w$]{0,80})\s{0,4}(?::\s{0,4}RegExp\s{0,4})?=\s{0,20}"
    r"(?:/(?![/*])|(?:new\s{1,4})?RegExp\s{0,4}\()"
)
# A pattern taken out of a list (`for (const { form, re } of RULES)`) is known by its name alone, so
# that counts only in a file that starts no program: `re` may be given anything there.
_PATTERN_NAME = re.compile(r"(?:re|rx|regexp?|pattern|\w*(?:Re|RE|_re|Rx|Regexp?|RegExp|Pattern))$")
_STARTS_PROGRAMS = re.compile(
    r"(?i:child_|\bchild\b[^\n]{0,12}process)|\bexeca|\bshelljs|\bzx\b"
)
_TAKEN_FROM_MODULE = re.compile(
    r"\bimport\b([^;\n\"']{1,300})\bfrom\b|\b(?:const|let|var)\s([^;=]{1,300})=\s{0,20}"
    r"(?:await\s{1,4})?(?:require|import|createRequire)\b"
)
_RECEIVER = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]{0,80})\.$")
_NAME = re.compile(r"(?<![\w$])[A-Za-z_$][\w$]*")
_CALL_REACH = 1500
_MAX_HOPS = 4
_MAX_USES = 60
_ASSIGNED = re.compile(
    r"(?:^|[\s,{(;])([A-Za-z_$][\w$]{0,80})[ \t]{0,20}(?::[^=\n]{0,60})?[=:]"
    r"[ \t]{0,20}[^=\n]{0,200}$"
)
_AS_NAME = re.compile(r"[^\n]{0,160}?\bas[ \t]{1,4}([A-Za-z_]\w{0,80})[ \t]{0,4}[:,)]")
_LOOP_NAME = re.compile(
    r"\bfor[ \t]{0,4}\(?[ \t]{0,4}(?:(?:const|let|var)[ \t]{1,4})?([A-Za-z_$][\w$]{0,80})"
    r"[ \t]{1,4}(?:of|in)[ \t][^\n]{0,200}$"
)
_CALLBACK_NAME = re.compile(
    r"[^\n;]{0,200}?\.(?:forEach|map|filter)\(\s{0,4}(?:async\s{1,4})?\(?\s{0,4}"
    r"([A-Za-z_$][\w$]{0,80})"
)
# Where a program says its relative paths start: `cwd=...`, `os.chdir(...)`, `sys.path.insert(...)`.
_WORKING_DIR = re.compile(
    r"(?:\bcwd\s{0,4}[:=]|\bchdir\s{0,4}\(|\bsys\.path\.(?:insert|append|extend)\s{0,4}\()"
    r"[^\n;]{0,200}"
)
# Methods of a path object that read what it names: `(FOLDER / name).read_text()`.
_PATH_METHODS = ("read_text", "read_bytes", "open", "glob", "rglob", "iterdir")
_METHOD_AFTER = re.compile(r"[^\n;=]{0,160}?\.(" + "|".join(_PATH_METHODS) + r")\s{0,4}\(")
_CD = re.compile(r"\bcd[ \t]{1,4}([\w./-]{1,200})[ \t]{0,4}(?:&&|;)")
_UNKNOWN_PIECE = re.compile(r"\$?\{|\*|%s")
_PY = (".py", ".pyw")


@dataclass(frozen=True)
class PathUse:
    """A file of the component that a string names, or (``folder``) a folder or a pattern over
    one."""

    path: str
    offset: int
    folder: bool


class ComponentPaths:
    """Looks up written paths among the files of an index: no file system access."""

    def __init__(self, index: FileIndex):
        self.by_path: dict[str, IndexedFile] = {f.relpath: f for f in index.files}
        self._lower = {p.lower(): p for p in self.by_path}
        # What each file loads, once worked out (`loaded_code.loaded_by`).
        self.loads: dict[str, tuple[str, ...]] = {}

    @cached_property
    def folders(self) -> dict[str, list[str]]:
        """Each folder of the component with the files directly in it."""
        out: dict[str, list[str]] = {}
        for path in self.by_path:
            folder = posixpath.dirname(path)
            out.setdefault(folder, []).append(path)
            while folder:
                folder = posixpath.dirname(folder)
                out.setdefault(folder, [])
        return out

    @cached_property
    def by_name(self) -> dict[str, list[str]]:
        """The files of each file name (lower case)."""
        out: dict[str, list[str]] = {}
        for path in self.by_path:
            out.setdefault(posixpath.basename(path).lower(), []).append(path)
        return out

    @cached_property
    def _last_parts(self) -> frozenset[str]:
        """Every last part a written path can end in and still name something here."""
        names = {posixpath.basename(folder).lower() for folder in self.folders}
        for name in self.by_name:
            names.add(name)
            names.add(posixpath.splitext(name)[0])
        return frozenset(names)

    def file(self, path: str) -> str | None:
        """``path`` as the index has it; a name written in another case still opens the file on
        Windows and macOS."""
        return path if path in self.by_path else self._lower.get(path.lower())

    def may_name(self, written: str) -> bool:
        return written.rstrip("/").rsplit("/", 1)[-1].lower() in self._last_parts


def starting_folders(relpath: str) -> list[str]:
    """Where a relative path written in ``relpath`` may start: its own folder, each folder above it
    (``Path(__file__).parent.parent / "data"``) up to the component root, ``src`` and ``lib``."""
    out: list[str] = []
    folder = posixpath.dirname(relpath)
    while folder:
        out.append(folder)
        folder = posixpath.dirname(folder)
    return [*out, "", "src", "lib"]


def join(start: str, written: str) -> str | None:
    """``written`` from the folder ``start``, or None when it leaves the component."""
    joined = posixpath.normpath(posixpath.join(start, written.replace("\\", "/").lstrip("/")))
    return None if joined.startswith("..") or joined == "." else joined


def quoted_strings(text: str) -> Iterator[tuple[str, int]]:
    """``(value, offset)`` of each one-line string of ``text``."""
    for count, m in enumerate(_STRING.finditer(text)):
        if count >= _MAX_STRINGS:
            return
        yield m.group(2), m.start()


def _pieces(text: str) -> Iterator[tuple[str, int]]:
    """``(written path, offset)`` of every string, and of every run of strings joined as a path."""
    run: list[tuple[str, str]] = []  # piece, separator before it
    last_end = -1
    for count, m in enumerate(_STRING.finditer(text)):
        if count >= _MAX_STRINGS:
            return
        gap = _GAP.fullmatch(text, last_end, m.start()) if last_end >= 0 else None
        if gap is None:
            run = []
        run.append((m.group(2), "" if gap is not None and gap.group("op") == "+" else "/"))
        run = run[-_MAX_PIECES:]
        last_end = m.end()
        path = m.group(2)
        yield path, m.start()
        for k in range(len(run) - 1, 0, -1):
            path = f"{run[k - 1][0]}{run[k][1]}{path}"
            yield path, m.start()


def _words(value: str) -> list[str]:
    """``value`` itself or, when it is a command line, each word of it."""
    value = value.strip()
    if not any(c.isspace() for c in value):
        return [value]
    folder = _CD.search(value)
    words = value.split()[:40]
    return words + [f"{folder.group(1).rstrip('/')}/{w}" for w in words] if folder else words


def _pattern_names(text: str) -> frozenset[str]:
    """The names a JavaScript file gives a regular expression and nothing else."""
    out = set()
    patterned = Counter(m.group(1) for m in _GIVEN_PATTERN.finditer(text))
    for name, patterns in islice(patterned.items(), _MAX_USES * 4):
        if f"{name}.exec(" not in text:
            continue
        given = len(re.findall(
            rf"(?<![\w$.]){re.escape(name)}\s{{0,4}}(?::[^=\n;,(){{}}]{{0,60}})?=(?![=>])", text))
        # A parameter or an import of the same name may hold anything.
        taken = re.search(
            rf"[{{,(]\s{{0,20}}{re.escape(name)}\s{{0,20}}[,)}}]\s{{0,20}}(?:=|\{{|from\b)", text)
        if given == patterns and not taken:
            out.add(name)
    if not _STARTS_PROGRAMS.search(text):
        called = {
            m.group(1) for m in re.finditer(r"(?<![\w$.])([A-Za-z_$][\w$]{0,80})\.exec\(", text)
            if _PATTERN_NAME.match(m.group(1))
        }
        if called:
            modules = " ".join(
                m.group(1) or m.group(2) for m in _TAKEN_FROM_MODULE.finditer(text))
            out |= called - set(re.findall(r"[\w$]+", modules))
    return frozenset(out)


def enclosing_calls(
    text: str, offset: int, patterns: frozenset[str] = frozenset()
) -> tuple[list[str], int]:
    """The names of the calls ``offset`` is an argument of, innermost first (the last part of each:
    ``run`` for ``subprocess.run(``), and the offset where the outermost of them starts. The
    ``exec`` of a regular expression (``patterns``: the names that hold one) is no such call."""
    calls: list[str] = []
    start = offset
    depth = 0
    i = offset - 1
    stop = max(0, offset - _CALL_REACH)
    while i >= stop:
        ch = text[i]
        if ch in "\"'`":
            # A string on the way is skipped whole when it opens on the same line.
            opened = text.rfind(ch, text.rfind("\n", 0, i) + 1, i)
            i = (opened if opened >= 0 else i) - 1
            continue
        if ch in ")]}":
            depth += 1
        elif ch in "([{":
            if depth:
                depth -= 1
            elif ch == "{" and text[max(0, i - 4) : i].rstrip().endswith((")", ">", ";", "}")):
                break  # a block of statements, not an object written as an argument
            else:
                callee = _CALLEE.search(text, max(stop, i - 80), i) if ch == "(" else None
                if callee and callee.group(1) == "for":
                    break  # `for (const d of ["plugins", "examples"])`: d holds the string
                start = i
                if callee:
                    start = callee.start()
                    if callee.group(1) != "exec" or not _matches_text(text, start, patterns):
                        calls.append(callee.group(1))
        elif ch == ";" and not depth:
            break
        i -= 1
    return calls, start


def _matches_text(text: str, callee: int, patterns: frozenset[str]) -> bool:
    """True if the ``exec`` at ``callee`` is the method of a regular expression."""
    before = text[max(0, callee - 320) : callee]
    if not before.endswith("."):
        return False
    if _PATTERN_LITERAL.search(before):
        return True
    receiver = _RECEIVER.search(before)
    return receiver is not None and receiver.group(1) in patterns


def _bound_names(text: str, offset: int, start: int) -> set[str]:
    """The variables that hold the expression around ``offset``: ``x = ...``, ``with ... as x``,
    the variable of a loop over it."""
    names: set[str] = set()
    line = text.rfind("\n", 0, start) + 1
    if start - line > 400:
        line = start - 400
    tail = text[offset : offset + 300]
    for m in (
        _ASSIGNED.search(text[line:start]), _LOOP_NAME.search(text[line:start]),
        _AS_NAME.match(tail), _CALLBACK_NAME.match(tail),
    ):
        if m:
            names.add(m.group(1))
    return names


class StringFlow:
    """Where the strings of one program go. What is found for a variable is kept: a long file hands
    the same few names around, and each is followed once."""

    def __init__(self, text: str):
        self._text = text
        self._names: dict[str, tuple[frozenset[str], frozenset[str]]] = {}
        self._patterns = _pattern_names(text) if ".exec(" in text else frozenset()

    @cached_property
    def _uses(self) -> dict[str, list[int]]:
        """Where each name stands in the text (the first ``_MAX_USES`` places)."""
        out: dict[str, list[int]] = {}
        for m in _NAME.finditer(self._text):
            places = out.setdefault(m.group(), [])
            if len(places) < _MAX_USES:
                places.append(m.start())
        return out

    def reaches(self, offset: int, wanted: frozenset[str]) -> bool:
        """True when the string at ``offset`` is handed to one of the ``wanted`` calls: as an
        argument however deep, or through the variables it is kept in."""
        calls, names = self._at(offset)
        seen: set[str] = set()
        for _ in range(_MAX_HOPS):
            if wanted.intersection(calls):
                return True
            fresh = names - seen
            if not fresh:
                return False
            seen |= fresh
            found = [self._of_name(name) for name in fresh]
            calls = {c for one, _ in found for c in one}
            names = {n for _, more in found for n in more}
        return bool(wanted.intersection(calls))

    def _at(self, offset: int) -> tuple[set[str], set[str]]:
        """The calls the expression at ``offset`` is handed to and the variables that hold it."""
        calls, start = enclosing_calls(self._text, offset, self._patterns)
        method = _METHOD_AFTER.match(self._text, offset)
        if method:
            calls.append(method.group(1))
        return set(calls), _bound_names(self._text, offset, start)

    def _of_name(self, name: str) -> tuple[frozenset[str], frozenset[str]]:
        if name not in self._names:
            calls: set[str] = set()
            names: set[str] = set()
            for use in self._uses.get(name, ()):
                more_calls, more_names = self._at(use)
                calls |= more_calls
                names |= more_names
            self._names[name] = frozenset(calls), frozenset(names)
        return self._names[name]


def in_comment(f: IndexedFile, offset: int) -> bool:
    """True if ``offset`` of a code file is in a comment or a Python docstring."""
    if f.suffix in _PY:
        return f.in_comment(offset) or f.in_python_docstring(offset)
    return f.in_c_comment(offset)


def working_folders(f: IndexedFile, paths: ComponentPaths) -> list[str]:
    """Folders of the component that ``f`` puts on ``sys.path`` or starts its programs in."""
    out: list[str] = []
    for m in _WORKING_DIR.finditer(f.text):
        if in_comment(f, m.start()):
            continue
        for written, _ in _pieces(m.group(0)):
            for start in starting_folders(f.relpath):
                folder = join(start, written)
                if folder and folder in paths.folders and folder not in out:
                    out.append(folder)
    return out


def _next_part(text: str, offset: int) -> tuple[str, bool] | None:
    """``(string, whole)``: what is written as the next part of the path the string at ``offset``
    is in, ``"fixtures"`` after ``"tests"`` in ``join(ROOT, "tests", "fixtures")``. ``whole`` is
    False when it may be only the start of a name (``"tests/" + "a" + n``). In a list of folders
    (``["plugins", "examples"]``) there is no next part."""
    this = _STRING.match(text, offset)
    gap = _GAP.match(text, this.end()) if this else None
    following = _STRING.match(text, gap.end()) if gap else None
    if gap is None or following is None:
        return None
    if gap.group("op") == ",":
        calls, start = enclosing_calls(text, offset)
        if not calls or calls[0] not in _JOIN_CALLS or "[" in text[start:offset]:
            return None
    whole = gap.group("op") != "+" and not _ADDED_TO.match(text, following.end())
    return following.group(2), whole


def named_paths(f: IndexedFile, paths: ComponentPaths) -> Iterator[PathUse]:
    """Each file and folder of the component that a string of ``f`` names, comments aside. A folder
    on the way to a path written out further (``join(ROOT, "tests", "fixtures", "a.json")``) is not
    named: the path is."""
    starts = [*starting_folders(f.relpath), *working_folders(f, paths)]
    seen: set[tuple[str, int]] = set()
    for value, offset in _pieces(f.text):
        for word in _words(value):
            # `examples/${name}.js`, f"examples/{name}.py", "examples/*.py", "./examples/": what
            # stands before the first unknown piece names a folder.
            unknown = _UNKNOWN_PIECE.search(word)
            if unknown:
                word = word[: word.rfind("/", 0, unknown.start()) + 1]
            if "/." in word:  # "examples/x/.." is examples
                word = posixpath.normpath(word) + ("/" if word.endswith("/") else "")
            if len(word) < 2 or not paths.may_name(word) or _ALTERNATIVE.match(f.text, offset):
                continue
            for start in starts:
                joined = join(start, word)
                if joined is None:
                    continue
                hit = None if word.endswith("/") else next(
                    (p for s in ("", *_CODE_SUFFIXES) if (p := paths.file(joined + s))), None)
                if hit is None and joined not in paths.folders:
                    continue
                if hit is None and not unknown and _written_further(f.text, offset, joined, paths):
                    continue
                key = (hit or joined, offset)
                if key not in seen and not in_comment(f, offset):
                    seen.add(key)
                    yield PathUse(key[0], offset, hit is None)
                break


def _written_further(text: str, offset: int, folder: str, paths: ComponentPaths) -> bool:
    """True if the path goes on past ``folder`` in the next string: to something the component has
    there, or to something it does not have, and then the path starts elsewhere
    (``join(ROOT, "scripts", "lib")`` written in tests/ is not tests/scripts)."""
    part = _next_part(text, offset)
    inner = join(folder, part[0]) if part else None
    if part is None or inner is None or not inner.startswith(f"{folder}/"):
        return False
    return (
        part[1] or inner in paths.folders
        or any(paths.file(inner + s) for s in ("", *_CODE_SUFFIXES))
    )


_IMPORT_BY_STRING = re.compile(
    r"\b(?:import_module|__import__|run_module|find_spec)\s{0,4}\(\s{0,40}[fr]?([\"'])"
    r"([\w.]{1,200})(\1|\{)"
    r"(?:\s{0,4},\s{0,4}(?:package\s{0,4}=\s{0,4})?[\"']([\w.]{1,200})[\"'])?"
)
_RUN_MODULE_FLAG = re.compile(
    r"(?:[\"']-m[\"']\s{0,20},\s{0,20}[\"']|\bpython[0-9.]{0,6}[ \t]{1,4}-m[ \t]{1,4})"
    r"([A-Za-z_][\w.]{0,200})"
)


def modules_by_name(f: IndexedFile) -> Iterator[tuple[str, bool]]:
    """``(dotted name, whole)`` of each Python module ``f`` imports or runs by a name in a string:
    ``import_module("examples.tool")``, ``[sys.executable, "-m", "examples.tool"]``. ``whole`` is
    False when the string is only the start of the name (``import_module("examples." + name)``)."""
    if f.suffix in _PY:
        for m in _IMPORT_BY_STRING.finditer(f.text):
            if in_comment(f, m.start()):
                continue
            name = m.group(2)
            if name.startswith("."):
                name = (m.group(4) or posixpath.dirname(f.relpath).replace("/", ".")) + name
            yield name.rstrip("."), m.group(3) != "{" and not name.endswith(".")
    for m in _RUN_MODULE_FLAG.finditer(f.text):
        if not in_comment(f, m.start()):
            yield m.group(1), True
