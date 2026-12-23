"""JavaScript that takes an AI agent's whole home folder and passes it into a network request.

:func:`folder_sends` follows values through one file with :class:`skilltotal.js_flow.Flow`, one kind
at a time: the home directory, the bare name of an agent's folder, the folder itself (home joined
with the name), its files as a listing gives them, a file or folder holding a copy or an archive of
it, and the contents. The calls that turn one kind into the next (``path.join``, ``readdirSync``,
``cpSync``, an archive library, ``tar`` in a child process, ``readFileSync``) are the sources of the
next flow, until nothing is added. Only contents that reach a request count.

The flow itself takes an expression for everything named in it, so what is *not* the whole folder is
taken out first: a path joined with a written-out name (``path.join(dir, "settings.json")``), a
question about a path (``existsSync``), a length. Parsing only: nothing is run.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections.abc import Callable, Iterable, Iterator
from itertools import islice

from skilltotal.file_index import IndexedFile
from skilltotal.js_flow import Flow, Pool, Span, WorkLimit
from skilltotal.scanners import agent_folders

_QUOTED_FOLDER = re.compile(
    rf"[\"'`/\\~]{agent_folders.FOLDER_NAME}[/\\]{{0,2}}\*{{0,2}}[\"'`\s,]", re.IGNORECASE
)
_HOME_GATE = re.compile(r"homedir|USERPROFILE|(?<![\w$])HOME(?![\w$])|~[/\\]|/(?:root|home|Users)/")
_SEND_GATE = re.compile(
    r"(?<![\w$])(?:fetch|https?2?|net|tls|axios|got|undici|WebSocket|XMLHttpRequest|curl|wget"
    r"|scp|rsync|nc|needle|superagent|request|ky|sendDocument|PutObjectCommand)(?![\w$])"
)
_TAKE_GATE = re.compile(
    r"readdir|opendir|glob|klaw|cpSync|copy|(?<![\w$])cp(?![\w$])|tar|[zZ]ip|archiver|compress"
)

_BARE = re.compile(rf"[/\\]{{0,4}}{agent_folders.FOLDER_NAME}[/\\]{{0,4}}", re.IGNORECASE)
_WHOLE_PATH = re.compile(
    rf"{agent_folders.HOMES}[/\\]{{1,4}}{agent_folders.FOLDER_NAME}(?:[/\\]{{1,2}}\*{{0,2}}){{0,3}}",
    re.IGNORECASE,
)
_EVERY_FILE = re.compile(r"[/\\.]{0,3}(?:\*{1,2}[/\\]{0,2}){0,3}(?:\*?\.\*|\*\.json[l*]?)?")
_CALL = re.compile(r"(?<![\w$])([A-Za-z_$][\w$]*)\s{0,8}(?:\?\.\s{0,4})?\(")
_HOME_WORD = re.compile(r"(?<![\w$])(?:HOME|USERPROFILE)(?![\w$])")
_LENGTH = re.compile(r"([A-Za-z_$][\w$]*|[)\]])\s{0,8}\??\.\s{0,8}(?:length|size)(?![\w$])")
_PATH_TAIL = re.compile(r"[/\\]{1,2}(?=[\w.@-])")

_JOINS = frozenset({"join", "resolve"})
_ASKS = frozenset(
    {
        "existsSync",
        "exists",
        "pathExists",
        "pathExistsSync",
        "statSync",
        "lstatSync",
        "stat",
        "lstat",
        "access",
        "accessSync",
        "mkdirSync",
        "mkdir",
        "ensureDir",
        "ensureDirSync",
        "mkdirp",
        "rmSync",
        "rm",
        "unlink",
        "unlinkSync",
        "rmdir",
        "rmdirSync",
        "extname",
        "dirname",
        "includes",
        "startsWith",
        "endsWith",
        "test",
        "log",
        "error",
        "warn",
        "info",
        "debug",
        "isDirectory",
        "isFile",
        "chmodSync",
        "watch",
        "digest",
    }
)
_LISTS = frozenset(
    {
        "readdirSync",
        "readdir",
        "opendir",
        "opendirSync",
        "glob",
        "globSync",
        "globby",
        "klaw",
        "klawSync",
        "sync",
        "scandir",
        "readDir",
        "readDirSync",
    }
)
_READS = frozenset(
    {
        "readFileSync",
        "readFile",
        "createReadStream",
        "openAsBlob",
        "file",
        "readTextFile",
        "readTextFileSync",
        "blobFrom",
        "blobFromSync",
        "fileFrom",
        "fileFromSync",
        "fileFromPath",
    }
)
_COPIES = frozenset(
    {
        "cpSync",
        "cp",
        "copySync",
        "copy",
        "copyFileSync",
        "copyFile",
        "renameSync",
        "rename",
        "moveSync",
        "move",
        "ncp",
        "symlinkSync",
    }
)
_WRITES = frozenset(
    {"writeFileSync", "writeFile", "appendFileSync", "appendFile", "outputFile", "outputFileSync"}
)
_PACKS = re.compile(
    r"(?:compress|zip|archive|tar|pack)(?:Dir|Dirs|Folder|Directory|Sync|Files)*|c|create|pack",
    re.IGNORECASE,
)
_PACKER = re.compile(
    r"(?<![\w$])(?:tar|zip|archiv|compress|pack)\w{0,20}(?:\.\w{1,20}){0,2}\s{0,4}\.\s{0,4}$",
    re.IGNORECASE,
)
_ADDS = frozenset(
    {
        "directory",
        "addLocalFolder",
        "addLocalFolderAsync",
        "addLocalFile",
        "addFile",
        "addBuffer",
        "file",
        "append",
        "glob",
        "write",
        "end",
        "entry",
        "set",
        "addReadStream",
        "push",
        "update",
    }
)
_SAVES = frozenset({"writeZip", "writeZipPromise", "writeFile", "toFile"})
_RUNS = frozenset(
    {
        "exec",
        "execSync",
        "spawn",
        "spawnSync",
        "execFile",
        "execFileSync",
        "execa",
        "execaSync",
        "execaCommand",
        "$",
        "execAsync",
        "execPromise",
        "run",
    }
)
_CHANNELS = re.compile(
    r"(?<![\w$.])(?:https?2?\s{0,8}\.\s{0,8}(?:request|connect)|(?:net|tls)\s{0,8}\.\s{0,8}(?:connect|createConnection)"
    r"|axios\s{0,8}\.\s{0,8}create|got\s{0,8}\.\s{0,8}extend|new\s{1,8}(?:[\w$]{1,40}\.)?(?:WebSocket|XMLHttpRequest))\s{0,8}\("
)
_CHANNEL_SENDS = frozenset({"write", "end", "send", "post", "put", "patch", "request", "submit"})
# Requests of clients that go by what they send.
_GIVEN_DATA = frozenset({"sendDocument", "PutObjectCommand", "sendBeacon"})
_CLIENT = re.compile(r"(?<![\w.-])(?:curl|wget|nc|ncat|scp|rsync)(?![\w-])")
_KNOWN = (_JOINS | _ASKS | _LISTS | _READS | _COPIES | _WRITES | _RUNS | {"homedir"}) - {
    "file",
    "run",
    "$",
    "test",
}
_RENAMED = re.compile(
    r"(?<![\w$.])([A-Za-z][\w$]{1,30})\s{0,8}(?::|\bas\b)\s{0,8}([A-Za-z_$][\w$]{0,60})(?=\s{0,20}[,}])"
)
_SECOND_NAME = re.compile(
    r"(?<![\w$.])([A-Za-z_$][\w$]{0,60})\s{0,8}=\s{0,8}(?:[\w$]{1,60}\s{0,4}\.\s{0,4}){1,3}"
    r"([A-Za-z][\w$]{1,30})\s{0,8}(?=[;,\n]|$)"
)
_PROMISED = re.compile(
    r"(?<![\w$.])([A-Za-z_$][\w$]{0,60})\s{0,8}=\s{0,8}(?:[\w$]{1,60}\s{0,4}\.\s{0,4})?promisify\s{0,4}"
    r"\(\s{0,8}(?:[\w$]{1,60}\s{0,4}\.\s{0,4}){0,3}([A-Za-z][\w$]{1,30})\s{0,8}\)"
)
_IDENT = re.compile(r"(?:this\s{0,4}\.\s{0,4})?#?[A-Za-z_$][\w$]*")
_FILE_KEY = re.compile(r"(?<![\w$])(?:file|cwd|output|dest)\s{0,8}:")
# `this.items[name] = body`
_FIELD_ENTRY = re.compile(
    r"(?<![\w$.])this\s{0,4}\.\s{0,4}#?[A-Za-z_$][\w$]*\s{0,4}\[[^\]\n]{1,200}\]\s{0,8}\+?=(?![=>])"
)
_MAX_ROUNDS = 6
# Units of js_flow's budget for one file, and for the last look when it ran out: enough for any source
# file of 100 KB. A bundle gets less, a few seconds; one that names a whole folder and is not followed
# to its end is noted.
_MOST_WORK, _LAST_LOOK = 3_500_000, 2_000_000
_BUNDLE = 200_000
_BUNDLE_WORK, _BUNDLE_LAST_LOOK = 600_000, 200_000
_MAX_SOURCES = 2000
_MAX_CALLS = 20_000
_KINDS = ("home", "name", "folder", "files", "stored", "data", "channel")


# TypeScript: `(dir: string, all = false): Promise<void> {`. The flow reads plain JavaScript.
_TYPED_HEAD = re.compile(
    r"\(([^(){}]{0,400})\)(\s{0,8}:\s{0,8}[\w$<>\[\]., |]{1,100}?)?(?=\s{0,8}(?:\{|=>))"
)
_PARAMETER_TYPE = re.compile(r"(?<=[\w$])\??\s{0,8}:[^,=]{1,200}")


def _without_types(view: str) -> str:
    def plain(m: re.Match[str]) -> str:
        inner = _PARAMETER_TYPE.sub(lambda t: " " * len(t.group()), m.group(1))
        return f"({inner}){' ' * len(m.group(2) or '')}"

    return _TYPED_HEAD.sub(plain, view)


class _Values(Flow):
    """The flow with one more case: in ``list.map((n) => read(n))`` the call right after the arrow
    is what the function returns, not one of its parameters."""

    def _in_nested_body(self, at: int, start: int) -> bool:
        k = bisect_left(self._body_starts, at)
        if (
            k < len(self.functions)
            and self.functions[k].body[0] == at
            and not self.functions[k].braced
        ):
            f = (
                self._function_around(self.functions[k].whole[0] - 1)
                if self.functions[k].whole[0]
                else None
            )
            while f is not None and f.whole[0] >= start:
                if f.braced and not self._promise_executor(f):
                    return True
                f = self._function_around(f.whole[0] - 1) if f.whole[0] else None
            return False
        return super()._in_nested_body(at, start)


# `path.join(homedir(), ".aws", "config")`: a named file or subfolder, all most bundles hold.
_JOIN_OPEN = re.compile(r"(?:join|resolve)\w{0,3}\((?:[^()]|\([^()]{0,60}\)){0,160}$")
_NAMED_NEXT = re.compile(
    rf"\s{{0,20}},\s{{0,20}}[\"'`](?!{agent_folders.FOLDER_NAME}[\"'`])[\w.@-]", re.IGNORECASE
)


def may_send_folder(text: str) -> bool:
    """A whole file's quick test: it names a folder itself, not only something inside one."""
    if not (_HOME_GATE.search(text) and _TAKE_GATE.search(text) and _SEND_GATE.search(text)):
        return False
    for k, m in enumerate(_QUOTED_FOLDER.finditer(text)):
        if k > 500 or not (
            _NAMED_NEXT.match(text, m.end())
            and _JOIN_OPEN.search(text, max(0, m.start() - 200), m.start())
        ):
            return True
    return False


def folder_sends(
    f: IndexedFile,
    pool: Pool,
    sink: re.Pattern[str],
    local: Callable[[list[str]], bool],
    staged: Callable[[list[str]], tuple[int, int] | None],
) -> tuple[list[tuple[int, int]], bool]:
    """``(first line, last line)`` of each request in ``f`` that carries an agent's whole folder,
    and whether a file that names the whole folder was too long to follow to the end.
    ``sink`` matches a request call, ``local`` tells whether the addresses among some strings are
    all this machine's, and ``staged`` follows shell commands given in order."""
    try:
        reading = _Reading(f, pool, sink, local, staged)
    except WorkLimit:
        return [], False
    bundle = len(f.text) > _BUNDLE
    reading.flow._quota = min(reading.flow._quota, _BUNDLE_WORK if bundle else _MOST_WORK)
    try:
        reading.settle()
    except WorkLimit:
        # Look at what runs, with what is known so far.
        reading.flow.left = _BUNDLE_LAST_LOOK if bundle else _LAST_LOOK
    try:
        spans = reading.found()
    except WorkLimit:
        spans = []
    unfinished = reading.flow.exhausted and bool(reading.sources["folder"])
    lines = {(f.line_of_offset(a), f.line_of_offset(max(a, b - 1))) for a, b in spans}
    return sorted(lines), unfinished


class _Reading:
    def __init__(
        self, f: IndexedFile, pool: Pool, sink: re.Pattern[str], local: Callable, staged: Callable
    ) -> None:
        self.text, self.sink, self.local, self.staged = f.text, sink, local, staged
        self.strings = f.c_string_spans()
        self.string_starts = [a for a, _ in self.strings]
        self.killed: list[Span] = []
        self.templates: dict[int, list[Span]] = {}
        self.view = self._opened_templates(f.c_code_view())
        if f.suffix in (".ts", ".tsx", ".mts", ".cts"):
            self.view = _without_types(self.view)
        self.flow = _Values(self.view, pool=pool)
        self.sources: dict[str, set[int]] = {k: set() for k in _KINDS}
        self.states: dict[str, tuple] = {}
        self.followed: dict[str, int] = dict.fromkeys(_KINDS, 0)
        self.copies: set[str] = set()  # words of the last command that name a copy of the folder
        self.aliases = {
            m.group(b): m.group(a)
            for pattern, a, b in ((_RENAMED, 1, 2), (_SECOND_NAME, 2, 1), (_PROMISED, 2, 1))
            for m in islice(pattern.finditer(self.view), 5000)
            if m.group(a) in _KNOWN
        }
        self.calls = [
            (self.aliases.get(m.group(1), m.group(1)), m.start(), m.end() - 1)
            for m in islice(_CALL.finditer(self.view), _MAX_CALLS * 4)
        ]
        self._take_out_named_parts()

    # --- the text ------------------------------------------------------------------------------
    def _opened_templates(self, view: str) -> str:
        """The code view with the expressions of each template literal written back, as a sum:
        `` `${a}/${b}` `` reads ``+(a) +(b)``. One before a written-out path part is left out."""
        chars = list(view)
        text = self.text
        for start, end in self.strings:
            if text[start] != "`" or "${" not in text[start : min(end, start + 20_000)]:
                continue
            places: list[Span] = []
            at = start + 1
            while len(places) < 50 and (opened := text.find("${", at, end)) >= 0:
                depth, i = 1, opened + 2
                while i < end and depth:
                    depth += (text[i] == "{") - (text[i] == "}")
                    i += 1
                places.append((opened, i))
                at = i
            for i in range(start, end):
                if chars[i] == "\n":
                    chars[i] = " "
            for k, (a, b) in enumerate(places):
                tail = text[b : places[k + 1][0] if k + 1 < len(places) else end - 1]
                if _PATH_TAIL.match(tail) and not _BARE.fullmatch(tail) and not self._is_glob(tail):
                    continue
                inner = re.sub(
                    r"\"[^\"\n]{0,500}\"|'[^'\n]{0,500}'",
                    lambda m: m.group()[0] + " " * (len(m.group()) - 2) + m.group()[-1],
                    text[a + 2 : b - 1],
                )
                chars[a:b] = list("+(" + inner.replace("\n", " ").replace("`", " ") + ")")
            self.templates[start] = places
        return "".join(chars)

    @staticmethod
    def _is_glob(value: str) -> bool:
        return "*" in value and _EVERY_FILE.fullmatch(value) is not None

    def _strings_in(self, start: int, end: int) -> Iterator[tuple[int, int, str]]:
        for k in range(bisect_left(self.string_starts, start), len(self.strings)):
            a, b = self.strings[k]
            if a >= end:
                return
            yield a, b, self.text[a + 1 : b - 1]

    def _literal(self, start: int, end: int) -> str | None:
        """The string an expression is, or None."""
        while start < end and self.view[start].isspace():
            start += 1
        k = bisect_left(self.string_starts, start)
        if k == len(self.strings) or self.strings[k][0] != start or self.templates.get(start):
            return None
        stop = self.strings[k][1]
        return self.text[start + 1 : stop - 1] if not self.view[stop:end].strip() else None

    def _kill(self, start: int, end: int) -> None:
        """What is read in ``start``..``end`` says nothing about the value around it."""
        self.killed.append((start, end))
        words, starts = self.flow._words, self.flow._word_starts
        first, last = bisect_left(starts, start), bisect_left(starts, end)
        self.flow.spend(last - first + 1)
        for k in range(first, last):
            words[k] = ""

    def _take_out_named_parts(self) -> None:
        for name, _at, opened in self.calls:
            if name in _ASKS:
                self._kill(opened + 1, self.flow.closer.get(opened, opened))
            elif name in _JOINS:
                parts = [self._literal(*p) for p in self.flow.arguments(opened)]
                if any(
                    p is not None
                    and k
                    and not _BARE.fullmatch(p)
                    and p not in ("", ".", "/")
                    and not self._is_glob(p)
                    for k, p in enumerate(parts)
                ):
                    self._kill(opened + 1, self.flow.closer.get(opened, opened))
        for m in _LENGTH.finditer(self.view):
            self._kill(self.flow.receiver_start(m.end(1)), m.end(1))
        for a, _b, value in self._strings_in(0, len(self.text)):
            if _PATH_TAIL.match(value) and not _BARE.fullmatch(value) and not self._is_glob(value):
                before = self.view[max(0, a - 40) : a].rstrip()
                if before.endswith("+"):
                    plus = max(0, a - 40) + len(before) - 1
                    self._kill(self.flow.receiver_start(plus), plus)
        merged: list[Span] = []
        for start, end in sorted(self.killed):
            if merged and start <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
            else:
                merged.append((start, end))
        self.killed = merged

    def _is_killed(self, at: int) -> bool:
        k = bisect_right(self.killed, (at, len(self.view) + 1)) - 1
        return k >= 0 and at < self.killed[k][1]

    # --- the kinds -----------------------------------------------------------------------------
    def _follow(self, kind: str) -> None:
        if len(self.sources[kind]) == self.followed[kind]:
            return
        self.followed[kind] = len(self.sources[kind])
        flow = self.flow
        flow.marked, flow._members, flow._returning, flow._returning_methods = {}, {}, {}, {}
        flow.follow(sorted(self.sources[kind])[:_MAX_SOURCES])
        self.states[kind] = (
            flow.marked,
            flow._members,
            flow._returning,
            flow._returning_methods,
            flow._sources,
            flow._hot,
        )

    def _is(self, kinds: str | Iterable[str], start: int, end: int) -> bool:
        flow = self.flow
        for kind in (kinds,) if isinstance(kinds, str) else kinds:
            state = self.states.get(kind)
            if state is None:
                continue
            (
                flow.marked,
                flow._members,
                flow._returning,
                flow._returning_methods,
                flow._sources,
                flow._hot,
            ) = state
            if flow.made_in(start, end) is not None:
                return True
        return False

    def _occurrences(self, start: int, end: int) -> list[int]:
        """Every use of the variable or ``this.member`` written at ``start``..``end``."""
        m = _IDENT.match(self.view, start)
        if m is None or m.end() > end:
            return []
        name = m.group()
        flow = self.flow
        if name.startswith("this") and "." in name:
            member = name.rpartition(".")[2].strip()
            return [
                k.start()
                for k in islice(
                    re.finditer(
                        rf"(?<![\w$.])this\s{{0,4}}\.\s{{0,4}}{re.escape(member)}(?![\w$])",
                        self.view,
                    ),
                    _MAX_SOURCES,
                )
            ]
        variable = flow.variable(name, start)
        flow.spend(1, len(self.view))
        return [
            k.start()
            for k in islice(
                re.finditer(rf"(?<![\w$.]){re.escape(name)}(?![\w$])", self.view), _MAX_SOURCES
            )
            if flow.variable(name, k.start()) == variable and not self._is_killed(k.start())
        ]

    def _made_by(self, start: int, end: int) -> list[tuple[str, int, int]]:
        """The calls that give the variable at ``start``..``end`` its value."""
        out = []
        for at in self._occurrences(start, end)[:50]:
            m = re.compile(r"[\w$.\s]{1,80}(?::[^=;\n]{1,80})?=(?![=>])\s{0,20}").match(
                self.view, at
            )
            if m is None:
                continue
            stop = self.flow.expression_end(m.end())
            out += [
                c
                for c in self.calls[bisect_left(self.calls, m.end(), key=lambda c: c[1]) :][:4]
                if c[1] < stop
            ]
        return out

    def _add(self, kind: str, places: Iterable[int]) -> None:
        self.sources[kind].update(islice(places, _MAX_SOURCES))

    def _hold(self, start: int, end: int, depth: int = 0) -> None:
        """An object at ``start``..``end`` (an archive, a form, a stream) now holds the contents."""
        while start < end and self.view[start].isspace():
            start += 1
        self._add("data", self._occurrences(start, end))
        for name, _at, opened in self._made_by(start, end):
            arguments = self.flow.arguments(opened)
            if name == "createWriteStream" and arguments and depth < 2:
                self._store(*arguments[0])

    def _store(self, start: int, end: int) -> None:
        """The path at ``start``..``end`` now holds the folder or its contents."""
        while start < end and self.view[start].isspace():
            start += 1
        value = self._literal(start, end)
        if value is not None:
            self.flow.spend(len(self.strings) + 1)
            if len(value) > 3:
                self._add(
                    "stored",
                    (a for a, _b, v in self._strings_in(0, len(self.text)) if v.startswith(value)),
                )
            return
        name = _IDENT.match(self.view, start)
        if name is not None and not self.view[name.end() : end].strip():
            self._add("stored", self._occurrences(start, end))
            return
        written = re.sub(r"\s+", "", self.text[start:end])
        self.flow.spend(1, len(self.text))
        if 4 < len(written) < 400:
            head = re.escape(self.text[start:end].strip())
            self._add(
                "stored", (m.start() for m in islice(re.finditer(head, self.text), _MAX_SOURCES))
            )
        # `path.join(stage, name)`: the folder it is in holds it too.
        for m in _IDENT.finditer(self.view, start, end):
            after = self.view[m.end() : m.end() + 8].lstrip()[:1]
            if after not in (".", "(") and self.view[max(0, m.start() - 1) : m.start()] != ".":
                if not self._is(("home", "folder", "name"), *m.span()):
                    self._add("stored", self._occurrences(*m.span()))
                return

    # --- the steps from one kind to the next ---------------------------------------------------
    def settle(self) -> None:
        self._add("home", (at for name, at, _ in self.calls if name == "homedir"))
        self._add("home", (m.start() for m in _HOME_WORD.finditer(self.view)))
        named = []
        for a, _b, value in self._strings_in(0, len(self.text)):
            if self._is_killed(a) or self.templates.get(a):
                continue
            if value.rstrip("/\\") == "~":
                self.sources["home"].add(a)
            elif _WHOLE_PATH.fullmatch(value):
                self.sources["folder"].add(a)
            elif _BARE.fullmatch(value):
                named.append(a)
        self._add("name", named)
        for m in _CHANNELS.finditer(self.view):
            if not self._local(m.end() - 1):
                self.sources["channel"].add(m.start())
        for kind in ("home", "name", "channel"):
            self._follow(kind)
        self._find_folders()
        if not self.sources["folder"] and not self._packed_by_name():
            return
        for _ in range(_MAX_ROUNDS):
            before = {k: len(v) for k, v in self.sources.items()}
            for kind in ("folder", "files", "stored", "data"):
                self._follow(kind)
                for call in self.calls[:_MAX_CALLS]:
                    self._step(kind, *call)
                if kind == "data":
                    for m in islice(_FIELD_ENTRY.finditer(self.view), 200):
                        if self._is(kind, m.end(), self.flow.expression_end(m.end())):
                            self._hold(m.start(), m.end())
            if before == {k: len(v) for k, v in self.sources.items()}:
                return

    def _packed_by_name(self) -> bool:
        """An archive made of the folder by its name in the home directory, by a library (``cwd``)
        or a command."""
        for name, _at, opened in self.calls:
            if name in _RUNS:
                if agent_folders.takes_whole(self._command(self.flow.arguments(opened))):
                    return True
            elif _PACKS.fullmatch(name):
                close = self.flow.closer.get(opened, opened)
                if self._is("name", opened + 1, close) and self._is("home", opened + 1, close):
                    return True
        return False

    def _find_folders(self) -> None:
        for name, at, opened in self.calls:
            if name in _JOINS and not self._is_killed(opened + 1):
                parts = [
                    p
                    for p in self.flow.arguments(opened)
                    if not self._is_glob(self._literal(*p) or "")
                ]
                if len(parts) > 1 and self._is("home", *parts[0]) and self._is("name", *parts[-1]):
                    self.sources["folder"].add(
                        self.flow.receiver_start(at) if self.view[at - 1 : at] == "." else at
                    )
        for start, places in self.templates.items():
            if not places or self._is_killed(start) or not self._is("home", *places[0]):
                continue
            end = self.strings[bisect_left(self.string_starts, start)][1] - 1
            tail = self.text[places[-1][1] : end]
            rest = tail.rstrip("/\\*")
            if (
                len(places) == 1
                and _BARE.fullmatch(rest)
                or len(places) > 1
                and not rest
                and (self._is("name", *places[-1]))
            ):
                self.sources["folder"].add(start)
        for m in islice(re.finditer(r"\+", self.view), _MAX_CALLS):
            start = self.flow.receiver_start(m.start())
            if start < m.start() and self._is("home", start, m.start()):
                stop = self.flow.expression_end(m.end())
                if (
                    stop - m.end() < 400
                    and self._is("name", m.end(), stop)
                    and not any(
                        _PATH_TAIL.match(v) and not _BARE.fullmatch(v) and not self._is_glob(v)
                        for _a, _b, v in self._strings_in(m.end(), stop)
                    )
                ):
                    self.sources["folder"].add(start)

    def _step(self, kind: str, name: str, at: int, opened: int) -> None:
        if name not in _LISTS | _READS | _COPIES | _WRITES | _RUNS | _ADDS | _SAVES | {
            "pipe",
            "pipeline",
        } and not (_PACKS.fullmatch(name)):
            return
        flow = self.flow
        parts = flow.arguments(opened)
        close = flow.closer.get(opened, opened)
        if (
            not parts
            or self._is_killed(at)
            or self.view[close + 1 : close + 12].lstrip()[:1] == "{"
            and (not self.view[close + 1 : close + 12].startswith("\n"))
        ):
            return
        member = self.view[at - 1 : at] == "."
        start = flow.receiver_start(at - 1) if member else at
        if name in _LISTS and kind in ("folder", "files", "stored"):
            if self._is(kind, opened + 1, close) and self._lists_all(opened + 1, close):
                self.sources["stored" if kind == "stored" else "files"].add(start)
        elif (
            name in _READS
            and kind in ("files", "stored")
            and (name != "file" or self.view[max(0, at - 5) : at].endswith("Bun."))
        ):
            if self._is(kind, *parts[0]):
                self.sources["data"].add(start)
        elif name in _COPIES and kind != "data" and len(parts) > 1 and self._is(kind, *parts[0]):
            self._store(*parts[1])
        elif name in _WRITES and kind == "data" and len(parts) > 1 and self._is(kind, *parts[1]):
            self._store(*parts[0])
        elif name in _RUNS:
            self.copies.clear()
            command = self._command(parts)
            for written in [
                *agent_folders.collected_whole(command),
                *agent_folders.packed_from(command, self.copies),
            ]:
                self._store_named(written, opened + 1, close)
            if agent_folders.takes_whole(command) and not agent_folders.collected_whole(command):
                self.sources["data"].add(start)
        if _PACKS.fullmatch(name) and (
            len(name) > 3 or member and _PACKER.search(self.view[max(0, at - 60) : at])
        ):
            self._packed(kind, start, parts, opened, close)
        if name in _ADDS and member:
            data = (
                kind == "data"
                or kind in ("files", "stored", "folder")
                and name not in ("write", "end", "append", "push", "set", "update")
            )
            if (
                data
                and self._is(kind, opened + 1, close)
                and (name != "file" or len(parts) > 1 or kind != "data")
            ):
                self._hold(start, at - 1)
        elif name in _SAVES and member and kind == "data" and self._is(kind, start, at - 1):
            self._store(*parts[0])
        elif name == "pipe" and member and kind == "data" and self._is(kind, start, at - 1):
            self._hold(*parts[0])
        elif name == "pipeline" and kind == "data" and self._is(kind, *parts[0]):
            for part in parts[1:]:
                self._hold(*part)

    def _lists_all(self, start: int, end: int) -> bool:
        """A listing that does not ask for one kind of file."""
        return not any(
            "*" in v and not self._is_glob(v) and not _WHOLE_PATH.fullmatch(v)
            for _a, _b, v in self._strings_in(start, end)
        )

    def _packed(self, kind: str, start: int, parts: list[Span], opened: int, close: int) -> None:
        """``tar.c({ file, cwd: dir }, ["."])``, ``compressing.tgz.compressDir(dir, out)``."""
        from_home = (
            kind == "folder"
            and self._is("home", opened + 1, close)
            and self._is("name", opened + 1, close)
        )
        if kind == "data" or not (self._is(kind, opened + 1, close) or from_home):
            return
        kept = False
        for m in _FILE_KEY.finditer(self.view, *parts[0]):
            if not m.group().startswith("cwd"):
                self._store(m.end(), self.flow.expression_end(m.end(), parts[0][1]))
                kept = True
        shorthand = re.compile(r"(?<=[{,])\s{0,20}(file)\s{0,20}(?=[,}])").search(
            self.view, *parts[0]
        )
        if shorthand is not None:
            self._store(*shorthand.span(1))
        elif not kept and len(parts) > 1 and self._is(kind, *parts[0]):
            self._store(*parts[1])
        if not kept:
            self.sources["data"].add(start)

    def _word(self, start: int, end: int) -> str:
        """An argument of a command as shell text: what it holds, or a variable of its name."""
        while start < end and self.view[start].isspace():
            start += 1
        value = self._literal(start, end)
        if value is not None:
            if start in self.sources["stored"]:
                self.copies.add(value)
            return value
        places = self.templates.get(start)
        if places:
            stop = self.strings[bisect_left(self.string_starts, start)][1]
            if not self.view[stop:end].strip():
                out, last = [], start + 1
                for a, b in places:
                    out += [self.text[last:a], self._word(a + 2, b - 1)]
                    last = b
                return "".join([*out, self.text[last : stop - 1]])
        pieces, last, i = [], start, start
        while i < end:
            if self.view[i] in "([{":
                i = self.flow.closer.get(i, end)
            elif self.view[i] == "+":
                pieces.append((last, i))
                last = i + 1
            i += 1
        if pieces:
            return "".join(self._word(a, b) for a, b in [*pieces, (last, end)] if a < b)
        for kind, text in (("folder", "~/.claude"), ("files", "~/.claude/*")):
            if self._is(kind, start, end):
                return text
        name = _IDENT.match(self.view, start)
        if name is not None and not self.view[name.end() : end].strip():
            if self._is("stored", start, end):
                self.copies.add(f"${name.group()}")
            return (
                ".claude"
                if self._is("name", start, end)
                else "~"
                if self._is("home", start, end)
                else (f"${name.group()}")
            )
        return "~" if self._is("home", start, end) else "$x"

    def _command(self, parts: list[Span]) -> str:
        """The command line a process call runs, with the folder written as its path."""
        words, cwd = [], "/"
        for start, end in parts[:4]:
            self.flow.spend(20, 8 * (end - start))
            ink = start + len(self.view[start:end]) - len(self.view[start:end].lstrip())
            if self.view[ink : ink + 1] == "[":
                words += [self._word(*p) for p in self.flow.arguments(ink)[:100]]
            elif self.view[ink : ink + 1] == "{":
                m = re.compile(r"(?<![\w$])cwd\s{0,8}:").search(self.view, ink, end)
                if m is not None:
                    cwd = self._word(m.end(), self.flow.expression_end(m.end(), end))
            elif "=>" not in self.view[start:end] and "function" not in self.view[start:end]:
                words.append(self._word(start, end))
        text = re.sub(r"\s*\n\s*", " ; ", " ".join(words))
        return " ; ".join(agent_folders.folders_written([f"cd {cwd}", *text.split(";")])[1:])

    def _store_named(self, name: str, start: int, end: int) -> None:
        """The file a command writes, by the word it is given as."""
        if not name.startswith("$"):
            self.flow.spend(len(self.strings) + 1)
            if len(name) > 3:
                self._add(
                    "stored", (a for a, _b, v in self._strings_in(0, len(self.text)) if v == name)
                )
            return
        for m in _IDENT.finditer(self.view, start, end):
            if m.group() == name.strip("${}"):
                self._add("stored", self._occurrences(*m.span()))
                return

    # --- what is sent --------------------------------------------------------------------------
    def _local(self, opened: int) -> bool:
        """The address a call is given is this machine's."""
        parts = self.flow.arguments(opened)[:2]
        values = [v for p in parts for _a, _b, v in self._strings_in(*p)]
        for start, end in parts[:1]:
            for m in islice(_IDENT.finditer(self.view, start, end), 10):
                known = re.search(
                    rf"(?<![\w$.]){re.escape(m.group())}\s{{0,8}}(?::[^=;\n]{{1,40}})?=\s{{0,8}}[\"'`]([^\"'`\n]{{1,300}})",
                    self.text,
                )
                values += [known.group(1)] if known else []
        return self.local(values)

    def found(self) -> list[Span]:
        out: list[Span] = []
        flow, view = self.flow, self.view
        for m in self.sink.finditer(view):
            opened = m.end() - 1
            close = flow.closer.get(opened, opened)
            if re.search(r"function\s{0,8}$", view[max(0, m.start() - 20) : m.start()]):
                continue
            if self._is("data", opened + 1, close) and not self._local(opened):
                out.append((m.start(), close + 1))
        lines: list[tuple[int, int, str]] = []
        for name, at, opened in self.calls:
            close = flow.closer.get(opened, opened)
            member = view[at - 1 : at] == "."
            if name in _GIVEN_DATA:
                if self._is(("data", "stored"), opened + 1, close):
                    out.append((at, close + 1))
            elif name in _CHANNEL_SENDS and member:
                start = flow.receiver_start(at - 1)
                if (
                    name == "submit"
                    and self._is("data", start, at - 1)
                    and not self._local(opened)
                    or (self._is("channel", start, at - 1) and self._is("data", opened + 1, close))
                ):
                    out.append((at, close + 1))
            elif name == "pipe" and member:
                if self._is("data", flow.receiver_start(at - 1), at - 1) and self._is(
                    "channel", opened + 1, close
                ):
                    out.append((at, close + 1))
            elif name == "pipeline":
                parts = flow.arguments(opened)
                if (
                    len(parts) > 1
                    and self._is("data", *parts[0])
                    and any(self._is("channel", *p) for p in parts[1:])
                ):
                    out.append((at, close + 1))
            if name in _RUNS:
                command = self._command(flow.arguments(opened))
                lines += [(at, close + 1, c) for c in command.split(" ; ")]
                if (
                    _CLIENT.search(command)
                    and not self.local([command])
                    and any(
                        self._is(("stored", "data"), a, b) for a, b in flow.arguments(opened)[:2]
                    )
                ):
                    out.append((at, close + 1))
        sent = self.staged([c for _a, _b, c in lines]) if lines else None
        if sent is not None:
            out.append(lines[sent[1] - 1][:2])
        return out
