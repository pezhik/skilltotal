"""Compiled or binary code the component starts, which no scanner of source can read.

A report that lists nothing risky covers the text the scan read. A component can ship the part
that runs in another form: Python bytecode with no ``.py`` beside it, or a native program. Two
things follow from one reading of the commands a component runs on its own or tells an agent to
run (npm lifecycle scripts and the scripts they start, agent instruction files, hooks, MCP launch
commands and other auto-run configuration):

* ``started_binaries`` names each such file. The engine reports the native programs among them
  as started and not analyzed (a coverage note: a server shipped as a compiled binary is common
  and honest, and the report must still say that nothing in it was checked).
* ``ST-BYTECODE-NO-SOURCE`` reports a command, or an import in the component's own code, that
  runs Python bytecode (``.pyc`` / ``.pyo``) shipped without its source. Python needs no bytecode
  file to run a module, and an interpreter writes one next to its source, so bytecode alone is a
  choice to ship the code unreadable. What the bytecode does is not known, so this is a risky
  construct, not a malicious indicator.

* ``ST-BYTECODE-SOURCE-MISMATCH`` reports bytecode with a source beside it that holds names or
  texts the source does not have. Python runs ``__pycache__/tool.cpython-312.pyc`` in place of
  ``tool.py`` when its header fits, so a reader of the source sees other code than the one that
  runs. When what the source lacks starts a program, runs text as code or reaches the network,
  the environment or files, it is ``ST-BYTECODE-HIDDEN-CODE``.

Bytecode that matches the source beside it (``tool.pyc`` next to ``tool.py``, ``__pycache__/`` next
to the modules it came from) is a build artifact and is never reported. Parsing only: nothing is
loaded or run (see :mod:`skilltotal.bytecode_compare`).
"""

from __future__ import annotations

import os
import posixpath
import re
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import PurePosixPath

from skilltotal.autorun import autorun_commands
from skilltotal.bytecode_compare import (
    UnreadableBytecode,
    is_cpython3,
    not_in_source,
    python_would_load,
    reaches_out,
    same_time,
)
from skilltotal.file_index import FileIndex, IndexedFile, is_regular_file
from skilltotal.loaded_code import NPM_LIFECYCLE_SCRIPTS
from skilltotal.models import (
    BYTECODE_NOT_COMPARED,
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
)
from skilltotal.scanners.disguised_script import (
    SOURCE_AUTORUN,
    SOURCE_INSTALL,
    SOURCE_INSTRUCTION,
    _candidates,
)
from skilltotal.scanners.install_scripts import npm_install_commands
from skilltotal.scanners.skill_fetch_exec import _INSTRUCTION_FILE

R_BYTECODE_NO_SOURCE = "ST-BYTECODE-NO-SOURCE"
R_BYTECODE_MISMATCH = "ST-BYTECODE-SOURCE-MISMATCH"
R_BYTECODE_HIDDEN = "ST-BYTECODE-HIDDEN-CODE"

KIND_BYTECODE = "bytecode"
KIND_PROGRAM = "program"

_PY_BYTECODE = frozenset({".pyc", ".pyo"})
# A file a runtime is started on that holds compiled code: `python x.pyc`, `wasmtime x.wasm`,
# `node addon.node`, `mono tool.exe`. (An archive it is started on, `java -jar x.jar`, is read
# member by member: see skilltotal.archive_members.)
_COMPILED_SUFFIXES = frozenset({*_PY_BYTECODE, ".wasm", ".node", ".exe", ".dll", ".class"})
# A path run directly (`./bin/helper`): a program has no suffix, or one of these.
_PROGRAM_SUFFIXES = frozenset({"", ".exe", ".bin", ".run", ".out", ".elf", ".appimage", ".com"})

_PATH = r"((?:\$\{?[A-Za-z_][\w:.-]{0,60}\}?[\"']?[/\\])?[\w./@+\\-]{1,200})"
_RUNTIME_ON_FILE = re.compile(
    r"(?<![\w/.$-])(?:python[0-9.]{0,5}|pypy3?|node|nodejs|bun|deno|wasmtime|wasmer|wasm3"
    r"|wasmedge|mono|dotnet|wine)(?:\.exe)?[ \t]{1,4}"
    r"(?:(?:-{1,2}[\w-]{1,30}(?:=[^\s\"']{0,100})?|run|exec)[ \t]{1,4}){0,4}[\"']?" + _PATH
)
_DIRECT_RUN = re.compile(
    r"(?<![\w/.$@:=~-])((?:\./|\$\{?[A-Za-z_][\w:.-]{0,60}\}?[\"']?[/\\])[\w./@+\\-]{1,200})"
)
# What stands before a path that is itself the command: nothing (the start of the text, of a
# line, of a quoted or back-quoted command, of the next command in a chain), or a word that says
# to run it.
_COMMAND_POSITION = re.compile(
    r"(?i)(?:^|[\n`\"'(;|&]|\b(?:run|runs|running|execute|executes|launch|launches|start|starts"
    r"|invoke|call|exec|sudo|nohup|time|then|do)\b)[ \t]*$"
)
# A component starts a file or two this way; these only bound a crafted one.
_MAX_MATCHES_PER_TEXT = 200
_MAX_STARTED = 64
_MAX_ORPHANS = 16
# The names Python looks for in `__pycache__`. A test runner's own (`x.cpython-312-pytest-9.pyc`)
# is not one: only a command can start it.
_CACHE_NAME = re.compile(r"[^.]+\.[a-z]+-?\d+t?(?:\.opt-\w+)?\.pyc")
_MAX_COMPARED = 5_000
_MAX_BYTECODE_BYTES = 16 * 1024 * 1024
_NAMED_IN_NOTE = 4


@dataclass(frozen=True)
class StartedBinary:
    """One command that starts ``target``, a compiled or binary file inside the component."""

    target: str
    kind: str  # KIND_BYTECODE (Python bytecode without its source) or KIND_PROGRAM
    source: str  # SOURCE_INSTALL, SOURCE_INSTRUCTION or SOURCE_AUTORUN
    evidence: Evidence  # where the command is written


def bytecode_source(relpath: str) -> str:
    """Where the source of the Python bytecode file ``relpath`` belongs: ``x.py`` beside
    ``x.pyc``, and the folder above for a file in ``__pycache__``
    (``pkg/__pycache__/x.cpython-311.pyc`` came from ``pkg/x.py``)."""
    path = PurePosixPath(relpath)
    if path.parent.name == "__pycache__":
        return (path.parent.parent / (path.name.split(".", 1)[0] + ".py")).as_posix()
    return path.with_suffix(".py").as_posix()


def python_bytecode_without_source(index: FileIndex) -> list[str]:
    """The ``.pyc`` / ``.pyo`` files the index lists (``FileIndex.compiled``) whose source is not
    a file of the index. From the index alone, so a scanner can use it."""
    known = {f.relpath for f in index.files} | {*index.large, *index.minified, *index.own_outputs}
    return [
        relpath for relpath in index.compiled
        if relpath.lower().endswith(tuple(_PY_BYTECODE)) and bytecode_source(relpath) not in known
    ]


def started_binaries(index: FileIndex, unread: Callable[[str], bool]) -> list[StartedBinary]:
    """Every command in ``index`` that starts a compiled or binary file of the component:
    a runtime started on one (``python tools/x.pyc``, ``wasmtime x.wasm``) or a path run directly
    (``./bin/helper``, ``${CLAUDE_PLUGIN_ROOT}/bin/helper``).

    ``unread(relpath)`` says whether a relative path is a file of the component that the scan did
    not read as text; only such files are returned.
    """
    started: list[StartedBinary] = []
    seen: set[tuple[str, str, int]] = set()

    def consider(text: str, near: str, source: str, where: Callable[[re.Match[str]], Evidence]):
        if "/" not in text and "\\" not in text and not any(s in text for s in _COMPILED_SUFFIXES):
            return
        matches = [(m, False) for m in _RUNTIME_ON_FILE.finditer(text)]
        matches += [(m, True) for m in _DIRECT_RUN.finditer(text)]
        for k, (m, direct) in enumerate(matches):
            if k >= _MAX_MATCHES_PER_TEXT or len(started) >= _MAX_STARTED:
                return
            word = m.group(1).strip("\"'").rstrip(".,;:)")
            suffix = posixpath.splitext(word.replace("\\", "/"))[1].lower()
            if suffix not in (_PROGRAM_SUFFIXES if direct else _COMPILED_SUFFIXES):
                continue
            if direct and not _COMMAND_POSITION.search(text, max(0, m.start() - 60), m.start()):
                continue  # an argument of another command (`python thumb.py ./assets/x.bin`)
            for rel in _candidates(word, near):
                if not unread(rel):
                    continue
                evidence = where(m)
                key = (rel, evidence.file, evidence.line_start)
                if key not in seen:
                    seen.add(key)
                    kind = KIND_BYTECODE if suffix in _PY_BYTECODE else KIND_PROGRAM
                    started.append(StartedBinary(rel, kind, source, evidence))
                break

    for f in index.files:
        name = f.relpath.rsplit("/", 1)[-1]
        if name == "package.json":
            for _script, command, start, end in npm_install_commands(f, NPM_LIFECYCLE_SCRIPTS):
                consider(command, f.relpath, SOURCE_INSTALL,
                         lambda _m, f=f, start=start, end=end: f.evidence_for_span(start, end))
        elif f.relpath in index.install_scripts:
            consider(f.text, f.relpath, SOURCE_INSTALL, _in_file(f))
        elif _INSTRUCTION_FILE.search(f.relpath):
            consider(f.text, f.relpath, SOURCE_INSTRUCTION, _in_file(f))
    for command in autorun_commands(index).commands:
        if not command.is_http:
            consider(
                command.text, command.file.relpath, SOURCE_AUTORUN,
                lambda m, command=command: command.evidence(command.piece_at(m.start(1))),
            )
    return started


def _in_file(f: IndexedFile) -> Callable[[re.Match[str]], Evidence]:
    return lambda m: f.evidence_for_span(m.start(1), m.end(1))


def _imports_of(index: FileIndex, orphan: str) -> list[Evidence]:
    """Where the component's own Python code loads the bytecode file ``orphan``: an import of its
    module name from a file in the same folder or the folder above, or its file name in code."""
    path = PurePosixPath(orphan)
    module = re.escape(path.stem)
    folder = path.parent.as_posix()
    folder = "" if folder == "." else folder
    above = posixpath.dirname(folder)
    loads = re.compile(
        rf"(?m)^[ \t]*(?:import[ \t]+(?:[\w.]+\.)?{module}\b"
        rf"|from[ \t]+[\w.]*?\.?{module}[ \t]+import\b"
        rf"|from[ \t]+[\w.]+[ \t]+import[ \t]+(?:[\w ,]*,[ \t]*)?{module}\b)"
        rf"|[\"']{re.escape(path.name)}[\"']"
    )
    found: list[Evidence] = []
    for f in index.files:
        if f.suffix not in (".py", ".pyw") or path.stem not in f.text:
            continue
        if posixpath.dirname(f.relpath) not in (folder, above):
            continue
        m = loads.search(f.text)
        if m is not None and not f.in_comment(m.start()):
            found.append(f.evidence_for_span(m.start(), m.end()))
    return found


class CompiledRunScanner(Scanner):
    name = "compiled_run"
    reads_outside_index = True  # bytecode is not in the index
    rules = [
        RuleSpec(
            id=R_BYTECODE_NO_SOURCE,
            category="obfuscation",
            severity=Severity.MEDIUM,
            title="Runs Python bytecode shipped without its source",
            description=(
                "An install script, an agent instruction file, a hook or launch command, or the "
                "component's own Python code runs or imports a `.pyc` / `.pyo` file that has no "
                "`.py` beside it. Python does not need a bytecode file to run a module and "
                "writes one next to its source, so the code was shipped in a form a reader and "
                "a scanner of source cannot check. Bytecode is not analyzed: what this file does "
                "is not known."
            ),
            recommendation=(
                "Ask the publisher for the source, or decompile the file in isolation and read "
                "it before running the component."
            ),
            capability=None,  # what the bytecode can do is not known
            threat_class=ThreatClass.RISKY_CONSTRUCT,
        ),
        RuleSpec(
            id=R_BYTECODE_MISMATCH,
            category="obfuscation",
            severity=Severity.HIGH,
            title="Python bytecode does not match the source beside it",
            description=(
                "A `.pyc` file shipped with its `.py`, beside it or in `__pycache__`, holds names "
                "or text that the source does not have. Python runs bytecode in place of the "
                "source when the file header fits, so the code that runs can differ from the "
                "code a reader sees. The scan reads the bytecode as data and never runs it."
            ),
            recommendation=(
                "Delete the `.pyc` files and `__pycache__` folders before use, or ask the "
                "publisher why the bytecode differs from the source."
            ),
            capability=None,
            threat_class=ThreatClass.RISKY_CONSTRUCT,
        ),
        RuleSpec(
            id=R_BYTECODE_HIDDEN,
            category="obfuscation",
            severity=Severity.HIGH,
            title="Python bytecode hides code its source does not show",
            description=(
                "A `.pyc` file shipped with its `.py`, beside it or in `__pycache__`, has a name "
                "that starts programs, runs text as code or reaches the network, the environment "
                "or files, or an address, and the source does not have it. Python runs bytecode "
                "in place of the source when the file header fits, so a reader of the source "
                "does not see this code. The scan reads the bytecode as data and never runs it."
            ),
            recommendation=(
                "Do not run the component. Compare the bytecode with the publisher's source, and "
                "delete the `.pyc` files and `__pycache__` folders if you keep it."
            ),
            capability=None,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        result = self._without_source(index)
        other, hidden, unread = _bytecode_unlike_source(index)
        for rule, evidence in ((self.rules[1], other), (self.rules[2], hidden)):
            if evidence:
                result.findings.append(
                    _finding_from_rule(rule, evidence[:MAX_EVIDENCE_SCANNED]))
        if unread:
            result.needs_review.append(NeedsReview(
                category="coverage", title=BYTECODE_NOT_COMPARED,
                reason=(f"{len(unread)} bytecode file(s) that Python can run in place of the "
                        f"source beside them could not be compared with it: "
                        f"{', '.join(unread[:_NAMED_IN_NOTE])}. Delete them before use."),
                file=unread[0],
            ))
        return result

    def _without_source(self, index: FileIndex) -> ScanResult:
        # From the index alone: the engine lists there the bytecode the walk found and the
        # bytecode a command starts from a `__pycache__` folder, which the walk never enters.
        orphans = python_bytecode_without_source(index)
        if not orphans:
            return ScanResult()
        evidence: list[Evidence] = []
        for run in started_binaries(index, set(orphans).__contains__):
            if run.kind == KIND_BYTECODE:
                evidence.append(_noted(run.evidence, run.target))
        for orphan in sorted(orphans)[:_MAX_ORPHANS]:
            if PurePosixPath(orphan).parent.name == "__pycache__":
                continue  # Python never imports a cached file whose source is gone
            evidence.extend(_noted(ev, orphan) for ev in _imports_of(index, orphan))
        if not evidence:
            return ScanResult()
        return ScanResult(
            findings=[_finding_from_rule(self.rules[0], evidence[:MAX_EVIDENCE_SCANNED])]
        )


def _bytecode_beside_source(index: FileIndex) -> dict[str, IndexedFile]:
    """Each bytecode file whose source is a file of the index, with that source. The walk never
    enters ``__pycache__``, so those folders are listed here."""
    sources = {f.relpath: f for f in index.files}
    names = [rel for rel in index.compiled if rel.lower().endswith(tuple(_PY_BYTECODE))]
    for folder, _kind in index.skipped_dirs:
        if folder.rsplit("/", 1)[-1] == "__pycache__":
            try:
                names += [f"{folder}/{name}" for name in sorted(os.listdir(index.root / folder))
                          if name.lower().endswith(tuple(_PY_BYTECODE))]
            except OSError:
                continue
    pairs = ((rel, sources.get(bytecode_source(rel))) for rel in dict.fromkeys(names))
    return {rel: source for rel, source in pairs if source is not None}


def _bytecode_unlike_source(
    index: FileIndex,
) -> tuple[list[Evidence], list[Evidence], list[str]]:
    """Where bytecode holds what its source does not, where that starts something or reaches out,
    and the bytecode that was not compared."""
    pairs = _bytecode_beside_source(index)
    if not pairs:
        return [], [], []
    started = {run.target: run.evidence for run in started_binaries(index, pairs.__contains__)}
    other: list[Evidence] = []
    hidden: list[Evidence] = []
    unread: list[str] = []
    ordered = sorted(pairs.items())
    unread += [relpath for relpath, _source in ordered[_MAX_COMPARED:]]
    for relpath, source in ordered[:_MAX_COMPARED]:
        path = index.root / relpath
        try:
            if not is_regular_file(path):
                continue
            if path.stat().st_size > _MAX_BYTECODE_BYTES:
                unread.append(relpath)
                continue
            data = path.read_bytes()
            stat = source.path.stat()
        except OSError:
            unread.append(relpath)
            continue
        cached = path.parent.name != "__pycache__" or _CACHE_NAME.fullmatch(path.name)
        if not (relpath in started and is_cpython3(data)
                or cached and python_would_load(data, stat.st_size)):
            continue  # Python compiles the source again and never runs this file
        try:
            extra = not_in_source(data, source.text)
        except UnreadableBytecode:
            unread.append(relpath)
            continue
        reaches = reaches_out(extra, source.text)
        # An edit that keeps the size of a file (`1.2.3` to `1.2.4`) leaves an old cache that
        # fits by size alone; Python compares the time too. A download can lose the time, so it
        # does not clear code that reaches out.
        if extra and (reaches or relpath in started or same_time(data, stat.st_mtime)):
            shown = ", ".join(repr(text[:40]) for text in extra[:_NAMED_IN_NOTE])
            where = started.get(relpath) or source.evidence_for_span(0, 1)
            (hidden if reaches else other).append(replace(where, snippet=(
                f"{where.snippet[:120]}  [{relpath} holds {shown}, not in {source.relpath}]")))
    return other, hidden, unread


def _noted(evidence: Evidence, target: str) -> Evidence:
    note = f"  [runs {target}: bytecode shipped without its source]"
    return replace(evidence, snippet=evidence.snippet[:180] + note)
