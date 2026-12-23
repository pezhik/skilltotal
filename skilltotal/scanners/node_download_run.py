"""A JavaScript install script that saves a download to a file and then runs that same file.

    get(url, (r) => r.pipe(createWriteStream(target)).on("close", () => spawn(target)));
    const { data } = await axios.get(url); fs.writeFileSync("x.exe", data); cp.exec("x.exe");

The shell spelling (``curl -o /tmp/p URL && /tmp/p``) and the Python one
(``ST-INSTALL-PY-DOWNLOAD-EXEC``) have their own readers. The file written and the file run are
matched by how the path is written: the same literal, the same name, the same expression, or a name
bound to one of them. A download that is only unpacked, moved or made executable is not run.

Two honest shapes are told apart and left to a review note: the download is hashed and the script
stops when the hash is wrong, or the only run asks the new binary for its version and reads the
answer. Pattern matching only; nothing is run.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from itertools import islice

from skilltotal.file_index import IndexedFile
from skilltotal.name_patterns import any_of
from skilltotal.scanners.alias_views import alias_view, span_on
from skilltotal.scanners.node_fetch_exec import _first_argument_end, _sources
from skilltotal.scanners.obfuscation import _balanced_end

_MAX_CALLS = 200
_NAME = r"[A-Za-z_$][\w$]{0,40}"
_WORD = r"(?<![\w$.])"

_WRITE_TOKENS = ("createWriteStream", "writeFile")
_RUN_TOKENS = ("child_process", "execa", "cross-spawn", "require(", "import(")
_CLIENT_LIBRARIES = (
    "node-fetch|cross-fetch|got|axios|needle|request|superagent|undici|download|follow-redirects|phin"
    "|bent|ky|make-fetch-happen|minipass-fetch|https?|node:https?"
)
# `const { get } = require("https")`, `const dl = require("download")`, `import got from "got"`.
_CLIENT_IMPORT = re.compile(
    rf"(?:const|let|var)\s{{1,3}}(\{{[^{{}}\n]{{1,200}}\}}|{_NAME})\s{{0,3}}=\s{{0,3}}"
    rf"require\(\s{{0,3}}[\"'](?:{_CLIENT_LIBRARIES})[\"']"
    rf"|\bimport\s{{1,3}}(?:\*\s{{1,3}}as\s{{1,3}})?(\{{[^{{}}\n]{{1,200}}\}}|{_NAME})\s{{1,3}}from\s{{1,3}}"
    rf"[\"'](?:{_CLIENT_LIBRARIES})[\"']"
)
_STREAM = re.compile(r"\bcreateWriteStream\s{0,3}\(")
_WRITE = re.compile(r"\bwriteFile(?:Sync)?\s{0,3}\(")
_FILLS_STREAM = re.compile(r"\.\s{0,3}pipe\s{0,3}\(|\bpipeline\s{0,3}\(|\.\s{0,3}write\s{0,3}\(")
_LOCAL_SOURCE = re.compile(r"\bcreateReadStream\b|\breadFile(?:Sync)?\b|\bcopyFile")
_RUN = re.compile(
    r"(?<![\w$])(?:(child_process|require\(\s{0,3}[\"'](?:node:)?child_process[\"']\s{0,3}\))"
    r"\s{0,3}\.\s{0,3}|(?<![.\w$]))"
    r"(execFileSync|execFile|execSync|exec|spawnSync|spawn|fork|execa|execaSync|require|import)"
    r"\s{0,3}\("
)
_SHELL_LINE = frozenset({"exec", "execSync", "execa", "execaSync", "spawn", "spawnSync"})
_LOADS = frozenset({"require", "import"})
_FUNCTION = re.compile(
    rf"\bfunction\s{{1,3}}({_NAME})\s{{0,3}}\(([^()]{{1,200}})\)"
    rf"|(?:const|let|var)\s{{1,3}}({_NAME})\s{{0,3}}=\s{{0,3}}(?:async\s{{0,3}})?"
    rf"(?:function\s{{0,3}}[\w$]{{0,40}}\s{{0,3}})?\(([^()]{{1,200}})\)"
)
_LITERAL = re.compile(r"""(["'`])((?:(?!\1)[^\\\n$]){1,300})\1""")
_STARTER = (
    r"(?:sudo|nohup|env|start|open|cmd(?:\.exe)?|(?:ba|z|da)?sh|node|python3?|powershell(?:\.exe)?"
    r"|pwsh|msiexec|rundll32|regsvr32|dpkg|rpm|installer)"
)
# The saved file (written \0 here) is what one part of a command line starts, not what `tar` or
# `chmod` in front of it reads.
_STARTED = re.compile(
    rf"^\s{{0,8}}(?:(?:[\w./\\:-]{{0,80}}[/\\])?{_STARTER}(?:\s{{1,4}}(?:-{{1,2}}[\w-]{{1,30}}|/\w{{1,10}}))"
    rf"{{0,6}}\s{{1,4}}){{0,4}}(?:\.[/\\])?\0(?![\w./\\-])"
)
_INTERPRETER = re.compile(
    rf"""^(?:process\.(?:execPath|argv0|argv\[0\])|["'`](?:[^"'`\n]{{0,80}}[/\\])?{_STARTER}["'`])$"""
)
_PARTS = re.compile(r"&&|\|\||[;|&\n]")
_VERSION_ONLY = re.compile(
    r"""^\s{0,8},\s{0,8}\[\s{0,8}["'`](?:-{1,2}[vV](?:ersion)?|version)["'`]\s{0,8},?\s{0,8}\]""")
_READS_RESULT = re.compile(r"(?:[=(,:]|\breturn|\bawait)\s{0,8}$")
# The digest of the download is compared, and the script stops on a difference.
_HASHED = re.compile(r"\bcreateHash\s{0,3}\(")
_COMPARED = re.compile(r"[!=]==?|\btimingSafeEqual\b|\.equals\(")
_STOPS = re.compile(r"\bthrow\b|\breject\s{0,3}\(|\bprocess\s{0,3}\.\s{0,3}exit\b")
_HASH_REACH = 700


@dataclass(frozen=True)
class NodeDownloadRun:
    """A download saved to a file and the call that runs the file, as spans of the script."""

    write: tuple[int, int]
    run: tuple[int, int]
    # Why the run is one an honest installer makes; empty when nothing says so.
    honest: str


def _plain(expression: str) -> str:
    """An expression as it is compared: no blanks, one kind of quote, no leading ``./``."""
    text = re.sub(r"\s+", "", expression).replace("'", '"').replace("`", '"')
    return text.replace('"./', '"')


def _arguments(text: str, start: int, end: int) -> list[tuple[int, int]]:
    """The first few arguments of the call whose arguments are ``text[start:end]``."""
    found = []
    while start < end and len(found) < 4:
        stop = _first_argument_end(text, start, end)
        found.append((start, stop))
        start = stop + 1
    return found


class _Script:
    def __init__(self, f: IndexedFile) -> None:
        self.f = f
        self.text = f.text
        self._bound: dict[str, str] | None = None

    def live(self, at: int) -> bool:
        return not (self.f.in_c_comment(at) or self.f.in_c_string(at))

    def call(self, start: int) -> list[tuple[int, int]]:
        return _arguments(self.text, start, _balanced_end(self.text, start))

    def bound(self, name: str) -> str:
        """What ``name`` is bound to, when the file binds it once."""
        if self._bound is None:
            values: dict[str, str] = {}
            for m in _BINDING.finditer(self.text):
                values[m.group(1)] = "" if m.group(1) in values else m.group(2)
            self._bound = values
        return self._bound.get(name, "")

    def keys(self, expression: str) -> set[str]:
        """The spellings of one path: as written, and as the name in it is bound."""
        expression = expression.strip()
        found = {_plain(expression)}
        if re.fullmatch(_NAME, expression):
            value = self.bound(expression).strip()
            if value:
                found.add(_plain(value))
        return found - {"", '""'}

    def requests(self) -> bool:
        """Whether the script asks the network for anything."""
        if _sources(self.f, self.text):
            return True
        names: set[str] = set()
        for m in _CLIENT_IMPORT.finditer(self.text):
            bound = m.group(1) or m.group(2)
            if bound.startswith("{"):
                parts = bound.strip("{}").split(",")
                names |= {p.split(":")[-1].split(" as ")[-1].strip() for p in parts}
            else:
                names.add(bound)
        names.discard("")
        if not names:
            return False
        calls = re.compile(
            rf"{_WORD}(?:{any_of(sorted(names))})\s{{0,3}}(?:\.\s{{0,3}}\w{{1,20}}\s{{0,3}})?\("
        )
        return any(self.live(m.start()) for m in islice(calls.finditer(self.text), _MAX_CALLS))

    def _from_response(self, value: str) -> bool:
        """Whether the bytes written are something the script received, not text it holds."""
        value = value.strip()
        if value[:1] in "\"'`" or _LOCAL_SOURCE.search(value) or value.startswith("JSON."):
            return False
        if "await" in value or re.search(r"\.(?:data|body|content|buffer|arrayBuffer)\b", value):
            return True
        for name in set(re.findall(rf"{_WORD}{_NAME}", value)) - {"Buffer", "new", "Uint8Array"}:
            held = self.bound(name)
            if held and (_LOCAL_SOURCE.search(held) or held.lstrip()[:1] in "\"'`{"):
                # `let b = ""; res.on("data", (c) => b += c)`: an empty text that is filled.
                if not re.search(rf"{_WORD}{re.escape(name)}\s{{0,3}}\+=", self.text):
                    continue
            return True
        return False

    def writes(self) -> list[tuple[tuple[int, int], set[str]]]:
        """``(span, spellings of the path)`` of each file the script saves received data to."""
        text = self.text
        found: list[tuple[tuple[int, int], str]] = []
        if _FILLS_STREAM.search(text):
            for m in islice(_STREAM.finditer(text), _MAX_CALLS):
                args = self.call(m.end())
                statement = text[text.rfind(";", 0, m.start()) + 1:m.start()][-300:]
                if args and self.live(m.start()) and not _LOCAL_SOURCE.search(statement):
                    found.append(((m.start(), args[0][1]), text[slice(*args[0])]))
        for m in islice(_WRITE.finditer(text), _MAX_CALLS):
            args = self.call(m.end())
            if len(args) < 2 or not self.live(m.start()):
                continue
            if self._from_response(text[slice(*args[1])]):
                found.append(((m.start(), args[1][1]), text[slice(*args[0])]))
        out = [(span, self.keys(path)) for span, path in found]
        # `function save(url, dest) { ... createWriteStream(dest) }` and then `save(URL, target)`.
        for (span, path), (_, keys) in zip(found, out, strict=True):
            if re.fullmatch(_NAME, path.strip()):
                keys |= self._passed_to(path.strip(), span[0])
        return [(span, keys) for span, keys in out if keys]

    def _passed_to(self, name: str, at: int) -> set[str]:
        owner = None
        for m in _FUNCTION.finditer(self.text, 0, at):
            params = [p.split("=")[0].strip() for p in (m.group(2) or m.group(4)).split(",")]
            if name in params:
                owner = (m.group(1) or m.group(3), params.index(name), m.end())
        if owner is None:
            return set()
        keys: set[str] = set()
        calls = re.compile(rf"{_WORD}{re.escape(owner[0])}\s{{0,3}}\(")
        for m in islice(calls.finditer(self.text), _MAX_CALLS):
            args = self.call(m.end())
            if len(args) > owner[1] and self.live(m.start()):
                keys |= self.keys(self.text[slice(*args[owner[1]])])
        return keys

    def _starts(self, expression: str, keys: set[str]) -> bool:
        """Whether a command line built by ``expression`` starts the saved file."""
        line = expression.strip()
        if re.fullmatch(_NAME, line) and _plain(line) not in keys:
            line = self.bound(line) or line
        names = [k for k in keys if re.fullmatch(_NAME, k)]
        paths = [k.strip('"') for k in keys if k[:1] == '"' == k[-1:] and k.count('"') == 2]
        if names:
            word = any_of(sorted(names))
            line = re.sub(rf"\$\{{\s{{0,3}}(?:{word})\s{{0,3}}\}}", "\0", line)
            # Outside the quotes a name is a value: `"start " + target`.
            line = re.sub(rf"(^|\+\s{{0,3}})(?:{word})(?=\s{{0,3}}(?:\+|$))", "\\1\0", line)
        line = re.sub(r"""["'`]\s{0,3}\+\s{0,3}|\s{0,3}\+\s{0,3}["'`]|["'`]""", "", line)
        for path in paths:
            line = line.replace(path, "\0")
        return any(_STARTED.search(part) for part in _PARTS.split(line[:4000]))

    def run_of(self, m: re.Match[str], keys: set[str]) -> bool:
        """Whether the call ``m`` runs the file whose path is spelled like one of ``keys``."""
        text, args = self.text, self.call(m.end())
        if not args:
            return False
        first = text[slice(*args[0])].strip()
        if self.keys(first) & keys:
            return True
        if m.group(2) in _LOADS or m.group(2) == "fork":
            return False
        if _INTERPRETER.match(first) and len(args) > 1:
            rest = text[slice(*args[1])].strip()
            if rest[:1] != "[":
                return False
            for start, end in _arguments(rest, 1, len(rest) - 1):
                word = rest[start:end].strip()
                if self.keys(word) & keys or self._starts(word, keys):
                    return True
                if word[:2] not in ('"-', "'-", "`-", '"/', "'/"):
                    return False
            return False
        return m.group(2) in _SHELL_LINE and self._starts(first, keys)

    def checked(self) -> bool:
        """Whether the script compares a digest and stops when it is wrong."""
        return any(
            self.live(m.start())
            and _COMPARED.search(self.text, m.end(), m.end() + _HASH_REACH)
            and _STOPS.search(self.text, m.end(), m.end() + _HASH_REACH)
            for m in islice(_HASHED.finditer(self.text), _MAX_CALLS)
        )

    def only_asks_version(self, m: re.Match[str]) -> bool:
        args = self.call(m.end())
        return bool(args) and (
            _VERSION_ONLY.match(self.text[args[0][1]:args[0][1] + 200]) is not None
            and _READS_RESULT.search(self.text, max(0, m.start() - 40), m.start()) is not None
        )


_BINDING = re.compile(
    rf"(?:const|let|var)\s{{1,3}}({_NAME})\s{{0,3}}=(?![=>])\s{{0,3}}([^;\n]{{1,300}})"
)


def download_runs(f: IndexedFile) -> list[NodeDownloadRun]:
    """Each download ``f`` saves to a file and then runs, one per run."""
    if not any(t in f.text for t in _WRITE_TOKENS) or not any(t in f.text for t in _RUN_TOKENS):
        return []
    view = alias_view(f) or f
    script = _Script(view)
    runs = [m for m in islice(_RUN.finditer(view.text), _MAX_CALLS) if script.live(m.start())]
    if not runs or not script.requests():
        return []
    writes = script.writes()
    if not writes:
        return []
    checked = script.checked()
    found: list[NodeDownloadRun] = []
    for m in runs:
        write = next((span for span, keys in writes if script.run_of(m, keys)), None)
        if write is None:
            continue
        honest = ("its checksum is compared first" if checked
                  else "it is only asked for its version" if script.only_asks_version(m) else "")
        run = (m.start(), m.end())
        if view is not f:
            write, run = span_on(f, view, write), span_on(f, view, run)
        found.append(NodeDownloadRun(write, run, honest))
    return found
