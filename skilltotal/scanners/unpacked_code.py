"""JavaScript that unpacks compressed text and runs it, and modules that then replace themselves.

A loader keeps its real code out of the files as a compressed blob, inflates it when it is loaded
and hands the result to ``vm`` or to the module compiler::

    const g = JSON.parse(zlib.inflateRawSync(Buffer.from(BLOB, "base64")).toString());
    vm.runInThisContext(g.source)(require);
    fs.writeFileSync(fileURLToPath(import.meta.url), g.clean);

Unpacking alone is ordinary (tables, WebAssembly, HTTP bodies) and so is ``vm`` alone (bundlers,
test runners), so the first rule asks that what was unpacked reaches the *code* argument of a call
that runs code (:mod:`skilltotal.js_flow`). A context object, a file read from disk and compiled,
or a template built elsewhere in the same bundle does not count. The two halves may sit in two
files of the component, one importing the other's function. The second rule covers the last
line above: a file that decodes data, runs code, and overwrites or deletes itself, so what is on
disk afterwards is not what ran. There the flow is not asked for: no honest module does all three.
"""

from __future__ import annotations

import posixpath
import re
from bisect import bisect_left
from collections.abc import Callable, Iterable, Iterator, Sequence

from skilltotal.file_index import FileIndex, IndexedFile
from skilltotal.js_flow import Flow, Pool, WorkLimit, _Function
from skilltotal.js_paths import Constants, path_written_at
from skilltotal.loaded_code import loads_written_out
from skilltotal.models import (
    UNFOLLOWED_CODE,
    Capability,
    Evidence,
    NeedsReview,
    Severity,
    ThreatClass,
)
from skilltotal.scanners.base import (
    MAX_EVIDENCE_SCANNED,
    RuleSpec,
    Scanner,
    ScanResult,
    _finding_from_rule,
    aggregated_review,
)

R_UNPACK_EXEC = "ST-OBF-UNPACK-EXEC"
R_SELF_REWRITE = "ST-OBF-SELF-REWRITE"

_SUFFIXES = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts")

_UNPACKERS = (
    "inflateRawSync", "inflateSync", "gunzipSync", "unzipSync", "brotliDecompressSync",
    "zstdDecompressSync", "inflateRaw", "inflate", "gunzip", "ungzip", "unzip",
    "brotliDecompress", "zstdDecompress", "unzlibSync", "decompressSync", "createInflateRaw",
    "createInflate", "createGunzip", "createUnzip", "createBrotliDecompress",
    "createZstdDecompress", "DecompressionStream", "decompressFromBase64",
    "decompressFromEncodedURIComponent",
)
# Words other libraries use for something else (`_.unzip` regroups arrays, a balloon is inflated):
# they count in a file that has to do with packed data. `_.runInContext` is no part of `vm` either.
_AMBIGUOUS = frozenset({"inflate", "gunzip", "ungzip", "unzip"})
_PACKING = re.compile(
    r"zlib|pako|fflate|[Dd]ecompress|(?:inflate|gunzip|unzip)(?:Raw)?Sync|inflateRaw|[Gg]zip"
    r"|[Jj][Ss][Zz]ip|adm-zip|[Dd]eflate")
_VM_CONTEXT = re.compile(r"""["'`](?:node:)?vm["'`]|createContext|contextify""")
_VM_RUNNERS = ("runInThisContext", "runInNewContext", "runInContext", "compileFunction")
_CONSTRUCTED = ("Script", "SourceTextModule")
_UNPACKER = "|".join(sorted(_UNPACKERS, key=len, reverse=True))
_RUNNER = "|".join(_VM_RUNNERS)

_GATE = re.compile(r"zlib|flate|[Uu]nzip|ompress")
_RUN_GATE = re.compile(rf"{_RUNNER}|\bScript\b|\bWorker\b"
                       rf"|SourceTextModule|_compile\b|\bFunction\b|\beval\b"
                       r"|\bimport\s*\(")
_UNPACK_WORD = re.compile(rf"(?<![\w$])(?:{_UNPACKER})(?![\w$])")
# A call that runs its first argument as code. `Function` runs its last one.
_RUN_CALL = re.compile(
    rf"(?<![\w$])(?:(?P<vm>{_RUNNER}|_compile)|(?P<new>new\s+(?:[\w$]+\s*\.\s*)*(?:Script|SourceTextModule))"
    r"|(?P<worker>new\s+(?:[\w$]+\s*\.\s*)*Worker)"
    r"|(?P<fn>Function)|(?P<eval>eval)(?:\s*\))?|(?P<load>import))\s*(?:\?\.\s*)?\("
)
# `new Worker(code, { eval: true })` runs its first argument; without the option it is a path.
_EVAL_OPTION = re.compile(r"(?<![\w$])eval\s{0,8}:\s{0,8}(?:true|!\s{0,8}0|1)(?![\w$])")
# `import("data:text/javascript;base64," + BLOB)`: the runtime decodes the blob, so no call does.
_DATA_MODULE = re.compile(
    r"data:(?:text|application)/(?:java|ecma)script[^\"'`\n]{0,40};base64,", re.IGNORECASE)
_LONG_BASE64 = re.compile(r"\s{0,40}[\"'`]?[A-Za-z0-9+/=_-]{200}")
_LONG_LITERAL = re.compile(r"[\"'`][A-Za-z0-9+/=_-]{200}")
_PACKING_LIBRARY = re.compile(r"zlib|pako|fflate|[Dd]ecompress")
# How many functions deep a wrapper around an unpacker is looked for.
_MAX_WRAPPED = 5
_GLOBAL_OWNER = re.compile(r"(?:^|[^\w$.])(?:globalThis|global|window|self)\s*\??\.\s*$")
# One of the runners named without being called: bound to another name, or handed to a function.
_RUN_WORD = re.compile(rf"(?<![\w$])(?:{_RUNNER}|_compile|Script|SourceTextModule|eval)(?![\w$])")
# `Script` without a call is any enum's member (`ResourceType.Script`) unless the file has `vm`.
_VM_MODULE = re.compile(r"""["'`](?:node:)?vm["'`]""")
# `zlib["inflateRawSync"]` is `zlib.inflateRawSync`; written over at the same length.
_BRACKET_NAME = re.compile(
    r"(?<=[\w$)\]])\s{0,4}(?:\?\.)?\[\s{0,4}([\"'`])([A-Za-z_$][\w$]{0,60})\1\s{0,4}\]")
_COMPUTED = re.compile(r"\[\s{0,4}([A-Za-z_$][\w$]{0,60})\s{0,4}\]\s{0,4}\(")
_BASE64 = re.compile(
    r"\bBuffer\s{0,4}\.\s{0,4}from\s{0,4}\([^;]{0,400}?[\"'`](?:base64(?:url)?|hex)[\"'`]"
    r"|(?<![\w$.])atob\s{0,4}\(")
_STRINGIFIED = re.compile(r"\bJSON\s*\.\s*stringify\s*\(")

# The calls that replace or remove a file, and which argument is that file.
_REPLACES = re.compile(
    r"(?<![\w$])(?:(writeFileSync|writeFile|createWriteStream|truncateSync|truncate|unlinkSync"
    r"|unlink|rmSync|rm)|(renameSync|rename|copyFileSync|copyFile|cpSync))\s{0,8}\(")
_REPLACE_GATE = re.compile(r"writeFile|createWriteStream|truncate|unlink|rmSync|\brm\b|rename"
                           r"|copyFile|cpSync")
_OWN_FILE_GATE = re.compile(r"import\s*\.\s*meta|__filename|__dirname|module\s*\.\s*filename")


def _spelled_out(f: IndexedFile) -> tuple[IndexedFile, Sequence[int] | None]:
    """``f`` with spliced strings joined and bracket members written as plain ones, and the
    offset map back to the file (None when the offsets are the file's own)."""
    folded = f.concat_folded_or_none()
    text, idx = folded if folded is not None else (f.text, None)

    def dotted(m: re.Match[str]) -> str:
        return ("." + m.group(2)).ljust(len(m.group()))

    plain = _BRACKET_NAME.sub(dotted, text)
    if plain == f.text:
        return f, None
    return IndexedFile(path=f.path, relpath=f.relpath, text=plain, run_as=f.run_as,
                       _line_starts=FileIndex._compute_line_starts(plain)), idx


_HOLDS_WORD = re.compile(
    r"(?<![\w$.])([A-Za-z_$][\w$]{0,60})\s{0,8}=\s{0,8}([\"'`])([\w$]{1,60})\2")


def _constants(f: IndexedFile, view: str, words: frozenset[str]) -> Iterator[int]:
    """Offsets of `[NAME](` where NAME holds one of ``words``: `const m = "eval"; g[m](x)`."""
    names = {m.group(1) for m in _HOLDS_WORD.finditer(f.text) if m.group(3) in words}
    for m in _COMPUTED.finditer(view) if names else ():
        if m.group(1) in names:
            yield m.start()


class _Reading:
    """One file: what it unpacks, and the calls in it that run code."""

    unpacks: list[int]

    def __init__(
        self, f: IndexedFile, source: IndexedFile, idx: Sequence[int] | None,
        unpackers: Iterable[str] = (), pool: Pool | None = None,
    ) -> None:
        """``f``: ``source`` spelled out, ``idx`` the way back. ``unpackers`` are functions of
        other files that return what they unpacked."""
        self.file, self.source, self.idx = f, source, idx
        self.view = f.c_code_view()
        self.constants = Constants(f.text)
        self.flow = Flow(self.view, pool=pool or Pool())
        self._blobs: list[tuple[int, int]] | None = None
        self._has_vm = _VM_CONTEXT.search(f.text) is not None
        # The words that name what they say, and those that name a function written in this file.
        words, own = [], []
        packing = _PACKING.search(f.text) is not None or _BASE64.search(f.text) is not None
        for m in _UNPACK_WORD.finditer(self.view):
            if self._own_functions(m):
                own.append(m)
            elif packing or m.group() not in _AMBIGUOUS:
                words.append(m)
        self.unpacks = [
            m.start() for m in words
            if self._is_call(m.end()) or m.group() == "DecompressionStream"
        ] + list(_constants(f, self.view, frozenset(_UNPACKERS)))
        self.unpacks += self._alias_calls(words)
        wrappers = self._wrappers(own, words) if own else []
        self.unpacks += [m.start() for m in wrappers if self._is_call(m.end())]
        self.unpacks += self._alias_calls(wrappers)
        for name in unpackers:
            self.unpacks += [
                m.start() for m in re.finditer(rf"(?<![\w$]){re.escape(name)}(?![\w$])", self.view)
                if self._is_call(m.end())
            ]

    def _own_functions(self, m: re.Match[str]) -> list[_Function]:
        """The functions of this file that the bare word ``m`` names. `zlib.unzip` is none of them,
        whatever else the file defines under that name."""
        if self.view[max(0, m.start() - 40):m.start()].rstrip()[-1:] == ".":
            return []
        return self.flow.functions_named(m.group(), m.start())

    def _wrappers(
        self, own: list[re.Match[str]], words: list[re.Match[str]]
    ) -> list[re.Match[str]]:
        """Those of ``own`` whose function unpacks: it uses a real unpacker, or another such
        function, or it is an unpacker's code pasted beside encoded data."""
        real = sorted({*self.unpacks, *(m.start() for m in words)})
        text = self.file.text
        pasted = _BASE64.search(text) is not None or _LONG_LITERAL.search(text) is not None
        kept: list[re.Match[str]] = []
        for _ in range(_MAX_WRAPPED):
            more, rest = [], []
            for m in own:
                self.flow.spend(4)
                unpacks = pasted and m.group() not in _AMBIGUOUS
                for f in () if unpacks else self._own_functions(m):
                    k = bisect_left(real, f.body[0])
                    # The word a function is defined by is not a use of it.
                    unpacks = unpacks or k < len(real) and real[k] < f.body[1]
                    self.flow.spend(1, f.body[1] - f.body[0])
                    unpacks = unpacks or _PACKING_LIBRARY.search(text, *f.body) is not None
                (more if unpacks else rest).append(m)
            kept += more
            if not more or not rest:
                break
            real = sorted({*real, *(m.start() for m in more)})
            own = rest
        return kept

    def _runs_code(self, m: re.Match[str], word: str) -> bool:
        """Whether ``word``, a runner's name, is the runner: not a function of this file (what
        that one runs is looked at where it does), nor a library's own `runInContext`."""
        if word == "runInContext" and not self._has_vm:
            return False
        at = m.start() + m.group().find(word)
        return self.view[max(0, at - 40):at].rstrip()[-1:] == "." or not (
            self.flow.functions_named(word, at))

    def evidence(self, at: int) -> Evidence:
        start = at if self.idx is None else self.idx[at]
        return self.source.evidence_for_span(start, start + 1)

    def unpacked_evidence(self) -> list[Evidence]:
        places: dict[int, None] = {}
        try:
            for origin, run in self.run_unpacked():
                places[origin] = places[run] = None
        except WorkLimit:
            pass  # what was found stays; the flow remembers that it did not get to the end
        return [self.evidence(at) for at in places]

    def handed_to(self, names: set[str]) -> Iterator[tuple[int, int]]:
        """``(unpacking, call)`` for each call of one of ``names`` given unpacked data."""
        try:
            yield from self._handed_to(names)
        except WorkLimit:
            return

    def _handed_to(self, names: set[str]) -> Iterator[tuple[int, int]]:
        self.flow.spend(1, len(self.view))
        for m in re.finditer(r"(?<![\w$])([A-Za-z_$][\w$]*)\s*\(", self.view):
            if m.group(1) in names and self._is_call(m.end() - 1):
                for span in self.flow.arguments(m.end() - 1):
                    origin = self._made(*span)
                    if origin is not None:
                        yield origin, m.start()

    def _is_call(self, end: int) -> bool:
        """A call, not the definition of a method or function of that name."""
        opened = end + len(self.view[end:end + 40]) - len(self.view[end:end + 40].lstrip(" \t\n?."))
        if self.view[opened:opened + 1] != "(":
            return False
        close = self.flow.closer.get(opened, len(self.view))
        return not re.match(r"\s{0,8}\{", self.view[close + 1:close + 12])

    def _aliases(self, words: Iterable[re.Match[str]]) -> set[tuple[str, tuple[int, int]]]:
        """The variables bound to one of ``words``: `{ inflateRawSync: u } = require("zlib")`,
        `import { inflateRawSync as u }`, `const u = zlib.inflateRawSync`, the same promisified
        or bound."""
        found = set()
        for m in words:
            tail = self.view[m.end():m.end() + 100]
            renamed = re.match(r"\s*(?::|as\s)\s*([A-Za-z_$][\w$]*)\s*[,}=]", tail)
            if renamed is not None:
                found.add(self.flow.variable(renamed.group(1), m.end() + renamed.start(1)))
                continue
            if not re.match(r"\s*(?:\.\s*bind\s*\([^()]{0,60}\)\s*)?\)?\s*(?:[;,\n}]|$)", tail):
                continue
            head = self.view[max(0, m.start() - 160):m.start()]
            bound = re.search(
                r"([A-Za-z_$][\w$]*)\s*=\s*(?:\(\s*\d\s*,\s*)?(?:[\w$.]{1,60}\s*\(\s*)?"
                r"(?:[\w$]+(?:\([^()]{0,60}\))?\s*\.\s*){0,4}$", head)
            if bound is not None:
                at = max(0, m.start() - 160) + bound.start(1)
                found.add(self.flow.variable(bound.group(1), at))
        return found

    def _alias_calls(self, words: Iterable[re.Match[str]]) -> list[int]:
        aliases = self._aliases(words)
        if not aliases:
            return []
        out = []
        names = {name for name, _ in aliases}
        for m in re.finditer(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*\(", self.view):
            if m.group(1) in names and self.flow.variable(m.group(1), m.start()) in aliases:
                out.append(m.start())
        return out

    def _quoted_for_code(self, start: int, end: int) -> Callable[[int], bool] | None:
        """Skips data written into code as a JSON literal: it is a value there, not code."""
        self.flow.spend(1, end - start)
        spans = [
            (m.start(), self.flow.closer.get(m.end() - 1, end))
            for m in _STRINGIFIED.finditer(self.view, start, end)
            if not re.search(r"\bparse\s*\(\s*$", self.view[max(0, m.start() - 30):m.start()])
        ]
        return (lambda at: any(a <= at < b for a, b in spans)) if spans else None

    def _made(self, start: int, end: int) -> int | None:
        return self.flow.made_in(start, end, self._quoted_for_code(start, end))

    def run_unpacked(self) -> Iterator[tuple[int, int]]:
        """``(offset of the unpacking, offset of the run)`` for each run of unpacked code."""
        flow, view = self.flow, self.view
        flow.follow(self.unpacks)
        # Found once: nested calls would each search the rest of the file again.
        eval_options = [m.start() for m in _EVAL_OPTION.finditer(view)]
        run_words = [m for m in _RUN_WORD.finditer(view) if self._runs_code(m, m.group())]
        for m in _RUN_CALL.finditer(view):
            if m.group("vm") and not self._runs_code(m, m.group("vm")):
                continue
            if (m.group("fn") or m.group("eval") or m.group("load")) and (
                    view[max(0, m.start() - 12):m.start()].rstrip()[-1:] == "."
                    and not _GLOBAL_OWNER.search(view, max(0, m.start() - 40), m.start())):
                continue
            arguments = flow.arguments(m.end() - 1)
            if not arguments or not self._is_call(m.end() - 1):
                continue
            start, end = arguments[0]
            if m.group("fn"):
                start, end = arguments[-1]
            flow.spend(1, end - start)
            if m.group("load") and "data:" not in self.file.text[start:end]:
                continue
            if m.group("worker"):
                if len(arguments) < 2:
                    continue
                at = bisect_left(eval_options, arguments[1][0])
                if at == len(eval_options) or eval_options[at] >= arguments[1][1]:
                    continue
            origin = self._made(start, end)
            if origin is None and m.group("load"):
                origin = self._written_out(start, end)
            if origin is not None:
                yield origin, m.start()
        for at in [*self._alias_calls(run_words),
                   *_constants(self.file, view, frozenset((*_VM_RUNNERS, "_compile", "eval")))]:
            arguments = flow.arguments(view.find("(", at))
            origin = self._made(*arguments[0]) if arguments else None
            if origin is not None:
                yield origin, at
        # `runner(vm.Script, code)`, `runInThisContext.call(vm, code)`, `inflate(x).then(eval)`.
        has_vm = _VM_MODULE.search(self.file.text) is not None
        for m in run_words:
            if m.group() in _CONSTRUCTED and not has_vm:
                continue
            after = re.match(r"\s*\.\s*(?:call|apply)\s*\(", view[m.end():m.end() + 40])
            if after is not None:
                opened = m.end() + after.end() - 1
                spans = flow.arguments(opened)[1:]
            else:
                around = next(iter(flow._around(m.start())), -1)
                if (around < 1 or view[around] != "(" or self._is_call(m.end())
                        or not (view[around - 1].isalnum() or view[around - 1] in "_$")
                        or re.search(r"(?<![\w$])(?:if|while|for|switch|return|typeof)\s*$",
                                     view[max(0, around - 12):around])):
                    continue
                spans = [s for s in flow.arguments(around) if not s[0] <= m.start() < s[1]]
                handed = re.search(r"\.\s*(?:then|map|forEach|on)\s*$",
                                   view[max(0, around - 20):around])
                if handed is not None:
                    dot = max(0, around - 20) + handed.start()
                    spans = [(flow.receiver_start(dot), dot)]
            for span in spans:
                origin = self._made(*span)
                if origin is not None:
                    yield origin, m.start()
                    break

    def _written_out(self, start: int, end: int) -> int | None:
        """Where the long base64 text of a `data:` module spelled in ``start``..``end`` is."""
        text = self.file.text
        data = _DATA_MODULE.search(text, start, end)
        if data is None:
            return None
        if _LONG_BASE64.match(text, data.end()):
            return data.start()
        if self._blobs is None:
            self._blobs = list(self._blob_names())
        i = bisect_left(self._blobs, (data.end(), 0))
        if i < len(self._blobs) and self._blobs[i][0] < end:
            return self._blobs[i][1]
        return None

    def _blob_names(self) -> Iterator[tuple[int, int]]:
        """``(offset of a name, offset of its text)`` for each name of a long base64 constant.
        Found once: nested imports would each go through the rest of the file again."""
        text = self.file.text
        is_long: dict[int, bool] = {}
        for word in _WORD.finditer(text):
            self.flow.spend()
            at = self.constants.place(word.group())
            if at is None:
                continue
            if at not in is_long:
                is_long[at] = _LONG_BASE64.match(text, at) is not None
            if is_long[at]:
                yield word.start(), at

    def _is_own_file(self, start: int, end: int) -> bool:
        path = path_written_at(self.file.text, start, end, self.file.name, self.constants)
        return path is not None and posixpath.normpath(path) == self.file.name

    def rewrites_itself(self) -> tuple[int, int, int] | None:
        """``(decode, run, rewrite)`` offsets when the file does all three."""
        try:
            return self._rewrites_itself()
        except WorkLimit:
            return None

    def _rewrites_itself(self) -> tuple[int, int, int] | None:
        if not (_OWN_FILE_GATE.search(self.view) and _REPLACE_GATE.search(self.view)):
            return None
        decode = min(self.unpacks, default=-1)
        if decode < 0:
            plain = next((m for m in _BASE64.finditer(self.file.text)
                          if self.view[m.start()] == self.file.text[m.start()]), None)
            if plain is None:
                return None
            decode = plain.start()
        run = next((m.start() for m in _RUN_WORD.finditer(self.view)), None)
        if run is None:
            run = next((m.start() for m in re.finditer(
                r"(?<![\w$.])Function\s*\(", self.view)), None)
        if run is None:
            return None
        for m in _REPLACES.finditer(self.view):
            arguments = self.flow.arguments(m.end() - 1)
            position = 0 if m.group(1) else 1
            if len(arguments) > position and self._is_own_file(*arguments[position]):
                return decode, run, m.start()
        return None


class UnpackedCodeScanner(Scanner):
    name = "unpacked_code"
    rules = [
        RuleSpec(
            id=R_UNPACK_EXEC,
            category="obfuscation",
            severity=Severity.HIGH,
            title="Compressed code unpacked and run",
            description=(
                "The file decompresses data (zlib inflate, gunzip, brotli) and runs the result as "
                "code (vm.runInThisContext, new vm.Script, Module._compile, Function, eval, a "
                "worker given code, a data: import), or imports a data: module written as base64. "
                "What runs cannot be read in the file."
            ),
            recommendation=(
                "Unpack the blob offline and read it before trusting this component. Code that "
                "has nothing to hide can ship as a plain file."
            ),
            capability=Capability.DYNAMIC_CODE_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
        ),
        RuleSpec(
            id=R_SELF_REWRITE,
            category="obfuscation",
            severity=Severity.HIGH,
            title="Module decodes data, runs code and replaces its own file",
            description=(
                "The file decodes embedded data, runs code through vm, eval or the Function "
                "constructor, and overwrites or deletes itself. After the first run the file on "
                "disk is no longer the one that ran."
            ),
            recommendation=(
                "Do not run this component. If it already ran, the file on disk no longer shows "
                "what it did: compare it with the published copy and treat the machine as exposed."
            ),
            capability=Capability.DYNAMIC_CODE_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        unpacked: list[Evidence] = []
        rewritten: list[Evidence] = []
        unfinished: dict[str, None] = {}
        readings: list[_Reading] = []
        others: list[IndexedFile] = []
        pool = Pool(sum(len(f.text) for f in index.select(suffixes=_SUFFIXES)))
        for f in index.select(suffixes=_SUFFIXES):
            packed = _GATE.search(f.text) is not None
            itself = (_OWN_FILE_GATE.search(f.text) is not None
                      and _REPLACE_GATE.search(f.text) is not None)
            others.append(f)
            inlined = "data:" in f.text and _DATA_MODULE.search(f.text) is not None
            if not (packed or inlined or itself and _BASE64.search(f.text)):
                continue
            if f.name.endswith((".d.ts", ".d.mts", ".d.cts")):
                continue  # declarations hold no code
            plain, idx = _spelled_out(f)
            if not itself and not inlined and not _UNPACK_WORD.search(plain.text):
                continue
            runs = _RUN_GATE.search(plain.text) or _COMPUTED.search(plain.text)
            if not runs and not (_EXPORTS.search(f.text) and _UNPACK_WORD.search(plain.text)):
                continue
            reading = _reading(plain, f, idx, pool=pool)
            if reading is None:
                unfinished[f.relpath] = None
                continue
            if reading.unpacks:
                readings.append(reading)
            if reading.unpacks or inlined:
                unpacked += reading.unpacked_evidence()
            if itself:
                places = reading.rewrites_itself()
                if places is not None:
                    rewritten += [reading.evidence(at) for at in dict.fromkeys(places)]
            if reading.flow.exhausted or reading.constants.spent:
                unfinished[f.relpath] = None
        if readings and not unpacked:
            unpacked, more = _across_files(readings, others, pool)
            unfinished.update(dict.fromkeys(more))
        return ScanResult(
            findings=[
                _finding_from_rule(rule, _distinct(found)[:MAX_EVIDENCE_SCANNED])
                for rule, found in zip(self.rules, (unpacked, rewritten), strict=True) if found
            ],
            needs_review=[_unfinished_note(list(unfinished))] if unfinished else [],
            unfinished_files=list(unfinished),
        )


def _unfinished_note(files: list[str]) -> NeedsReview:
    return aggregated_review(
        category="coverage",
        title=UNFOLLOWED_CODE,
        places=[(path, None) for path in files],
        what="JavaScript file(s) unpack or decode data and are written so that following their "
             "values to the end takes too long, so the check for unpacked code that is run "
             "covered only a part of them",
        advice="Read them, or treat the component as unverified.",
    )


def _reading(
    plain: IndexedFile, f: IndexedFile, idx: Sequence[int] | None, unpackers: Iterable[str] = (),
    pool: Pool | None = None,
) -> _Reading | None:
    """The file read, or None when its structure alone is past the bound on work."""
    try:
        return _Reading(plain, f, idx, unpackers, pool)
    except WorkLimit:
        return None


# The two halves in two files: one exports the function that unpacks, or the one that runs its
# argument, and the other imports it. Names shorter than this are a bundler's, not a module's.
_EXPORTS = re.compile(r"\bexports?\b")
_IMPORTS = re.compile(r"\bimport\b|\brequire\b")
_RENAMED = re.compile(
    r"(?<![\w$.])([\w$]+)\s{1,20}as\s{1,20}([\w$]+)"
    r"|\bexports\s*\.\s*([\w$]+)\s*=\s*([\w$]+)")
_MODULE = re.compile(
    r"""\b(?:from|import|require)\s*\(?\s*(["'`])([^"'`\n]{1,300})\1""")
_MIN_SHARED_NAME = 4
_MAX_LINKED_FILES = 200


def _exported(text: str, names: set[str]) -> set[str]:
    """``names`` as other files know them: with the new name of `x as y` and `exports.y = x`."""
    if not _EXPORTS.search(text):
        return set()
    out = set(names)
    for m in _RENAMED.finditer(text):
        if (m.group(1) or m.group(4)) in names:
            out.add(m.group(2) or m.group(3))
    return {n for n in out if len(n) >= _MIN_SHARED_NAME and n not in _UNPACKERS}


def _module_name(path: str) -> str:
    """The word a module is imported by: its file name, or its folder's for an index file."""
    parts = [x for x in path.split("/") if x not in ("", ".", "..")]
    stem = re.sub(r"\.[cm]?[jt]sx?$", "", parts[-1]) if parts else ""
    return parts[-2] if stem == "index" and len(parts) > 1 else stem


def _called(f: IndexedFile) -> set[str]:
    """The words another file imports ``f`` by: its own name, and the package it belongs to."""
    names = {_module_name(f.relpath)}
    _, bundled, inside = f.relpath.rpartition("node_modules/")
    if bundled:
        parts = inside.split("/")
        names.add(parts[1 if inside.startswith("@") and len(parts) > 1 else 0])
    return names


def _imported(f: IndexedFile) -> set[str]:
    """The names of the modules ``f`` imports. A function called the same in a file it does not
    import links nothing."""
    return {_module_name(m.group(2)) for m in _MODULE.finditer(loads_written_out(f))}


def _across_files(
    readings: list[_Reading], files: list[IndexedFile], pool: Pool
) -> tuple[list[Evidence], list[str]]:
    """Evidence when what one file unpacks is run in another, and the files not read to the end."""
    found: list[Evidence] = []
    unfinished: list[str] = []
    known = {r.file.relpath: r for r in readings}
    makers: dict[str, _Reading] = {}
    for reading in readings:
        for name in _exported(reading.file.text, reading.flow.returns_it()):
            makers.setdefault(name, reading)
    # The readings by the names their files import, to look a runner's file up in.
    importers: dict[str, list[_Reading]] = {}
    for reading in readings:
        for name in _imported(reading.source):
            importers.setdefault(name, []).append(reading)
    linked = 0
    for f in files:
        if not _RUN_GATE.search(f.text) or not (
                _IMPORTS.search(f.text) or _EXPORTS.search(f.text)):
            continue
        used: list[str] = []
        if makers and _IMPORTS.search(f.text):
            imported = _imported(f)
            used = [
                n for n in {*_WORD.findall(f.text)} & makers.keys()
                if makers[n].file.relpath != f.relpath
                and not imported.isdisjoint(_called(makers[n].source))
            ]
        callers = [
            r for r in {id(r): r for n in _called(f) for r in importers.get(n, ())}.values()
            if r.file.relpath != f.relpath
        ] if _VM_WORD.search(f.text) else []
        if not used and not callers:
            continue
        linked += 1
        if linked > _MAX_LINKED_FILES:
            unfinished.append(f.relpath)
            continue
        if used:
            plain, idx = _spelled_out(f)
            linked_reading = _reading(plain, f, idx, sorted(used), pool)
            evidence = linked_reading.unpacked_evidence() if linked_reading is not None else []
            if evidence:
                maker = makers[min(used)]
                found += [maker.evidence(maker.unpacks[0]), *evidence]
            if linked_reading is None or linked_reading.flow.exhausted:
                unfinished.append(f.relpath)
        if callers:
            runners = _runner_names(known.get(f.relpath), f, pool)
            if runners is None:
                unfinished.append(f.relpath)
                continue
            for reading in callers if runners else ():
                for origin, call in reading.handed_to(runners):
                    found += [reading.evidence(origin), reading.evidence(call)]
                if reading.flow.exhausted:
                    unfinished.append(reading.source.relpath)
    return found, unfinished


_WORD = re.compile(r"[A-Za-z_$][\w$]*")
_VM_WORD = re.compile(rf"{_RUNNER}|_compile\b|\bScript\b|SourceTextModule")


def _runner_names(
    reading: _Reading | None, f: IndexedFile, pool: Pool
) -> set[str] | None:
    """The functions ``f`` exports that run one of their parameters as code through ``vm``; None
    when the file could not be read to the end."""
    if reading is None:
        plain, idx = _spelled_out(f)
        reading = _reading(plain, f, idx, pool=pool)
        if reading is None:
            return None
    names = set()
    try:
        for m in _RUN_CALL.finditer(reading.view):
            if m.group("fn") or m.group("eval") or m.group("load") or m.group("worker"):
                continue
            if m.group("vm") and not reading._runs_code(m, m.group("vm")):
                continue
            arguments = reading.flow.arguments(m.end() - 1)
            if arguments:
                names.add(reading.flow.function_given(*arguments[0]))
    except WorkLimit:
        return None
    return _exported(f.text, names - {""})


def _distinct(evidence: list[Evidence]) -> list[Evidence]:
    seen: dict[tuple[str, int, int], Evidence] = {}
    for e in evidence:
        seen.setdefault((e.file, e.line_start, e.line_end), e)
    return list(seen.values())
