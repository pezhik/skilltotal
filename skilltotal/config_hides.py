"""What a ``.skilltotal.toml`` found in the current folder keeps out of the report.

``skilltotal scan .`` applies the config of the current folder. In a person's own repository that
file is theirs: it may exclude test samples, ignore a rule or name a baseline. In a component
someone else wrote it is the author's, and it could hide what the scan is for. The tool cannot
tell the two apart, so the config is honored either way (score, gates, exit codes) and what it
hides is worked out here and said in the report.

How: the same analysis runs once more without the config, and the findings it has beyond the
report's are the hidden ones. It must not cost a second scan of a large repository:

- With nothing excluded the files are the same, so every scanner's result is replayed.
- With files excluded, a component of up to ``SMALL`` text is simply scanned again. In a larger one
  the scanners that take nearly all the time read only the excluded files and the files linked to
  them by name; what they found in the rest is taken from the first scan. The other scanners read
  everything again.
- Of the excluded files at most ``MAX_FILES`` files and ``MAX_BYTES`` of text are read, what the
  component declares as run or read by an agent first; the report says how many were left out.

Pure library: the CLI prints.
"""

from __future__ import annotations

import copy
import re
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

from skilltotal.baseline import fingerprint
from skilltotal.file_index import (
    FileIndex,
    IndexedFile,
    _matches_any,
    is_instruction_file,
    is_instruction_path,
)
from skilltotal.file_parts import MAX_PART_BYTES
from skilltotal.large_files import size_limit
from skilltotal.models import Evidence, Finding, Report, Severity, ThreatClass
from skilltotal.read_limits import DEFAULT_LIMITS, PARTS_SUFFIXES, ReadLimits

if TYPE_CHECKING:
    from skilltotal.config import Config
    from skilltotal.scanners.base import Scanner, ScanResult

# The most excluded text read to say what an exclude hides: about a minute of one process.
MAX_FILES = 2000
MAX_BYTES = 2 * 1024 * 1024
# Up to this much text besides the excluded, everything is read again: seconds, and exact.
SMALL = 512 * 1024
# The most rules listed, and locations listed for each (the counts are always complete).
MAX_RULES = 20
MAX_EVIDENCE = 5

# The scanners that take over nine tenths of a scan's time.
_SLOW_SCANNERS = frozenset({
    "prompt_surface", "secret_exfil", "python_ast", "postex", "mcp", "agent_config",
    "fetch_tunnel_launcher", "secrets", "obfuscation", "sensitive_paths", "shell_exec", "network",
    "clipper", "scoped_identity",
})


@dataclass(frozen=True)
class Hiding:
    """The part of a config that can take a finding out of the report."""

    path: str
    exclude: tuple[str, ...] = ()
    ignore: frozenset[str] = frozenset()
    policy: frozenset[str] = frozenset()  # rules [policy] sets to "ignore"
    baseline: frozenset[str] = frozenset()  # fingerprints

    def __bool__(self) -> bool:
        return bool(self.exclude or self.ignore or self.policy or self.baseline)


def hiding_of(config: Config, baseline: Iterable[str] = ()) -> Hiding | None:
    """What ``config``, found in the current folder, can hide; None when it hides nothing. Whose
    folder that is cannot be told: ``cd their-repo && skilltotal scan their.zip`` applies their
    config to an archive, a file or a folder elsewhere just as to the folder itself.
    ``baseline``: the fingerprints of the baseline the config names, when that one is applied."""
    if config.path is None:
        return None
    hiding = Hiding(
        path=str(config.path), exclude=tuple(config.exclude), ignore=frozenset(config.ignore),
        policy=frozenset(r for r, action in config.policy.items() if action == "ignore"),
        baseline=frozenset(baseline),
    )
    return hiding or None


@dataclass
class FirstScan:
    """The scanner results of the report's own analysis, reused by the one without the config.
    Passed to both as ``scan_cache``."""

    index: FileIndex | None = None
    results: dict[str, ScanResult] = field(default_factory=dict)

    def run(self, index: FileIndex, scanners: Sequence[Scanner],
            scan: Callable[[FileIndex, list[Scanner]], list[ScanResult]]) -> list[ScanResult]:
        if self.index is None:
            results = scan(index, list(scanners))
            self.index = index
            # The engine goes on to change the findings it is given.
            self.results = {s.name: copy.deepcopy(r)
                            for s, r in zip(scanners, results, strict=True)}
            return results
        if _same_content(self.index, index):
            return [copy.deepcopy(self.results[s.name]) for s in scanners]
        if sum(len(f.text) for f in self.index.files) <= SMALL:
            return scan(index, list(scanners))
        slow = [s for s in scanners if s.name in _SLOW_SCANNERS]
        rest = [s for s in scanners if s.name not in _SLOW_SCANNERS]
        fresh = {s.name: r for s, r in zip(rest, scan(index, rest), strict=True)}
        part = index._with_same_walk(_changed_and_linked(self.index, index))
        for s, r in zip(slow, scan(part, slow), strict=True):
            fresh[s.name] = _merged(r, copy.deepcopy(self.results[s.name]))
        return [fresh[s.name] for s in scanners]


def _same_content(a: FileIndex, b: FileIndex) -> bool:
    from skilltotal.scan_cache import index_digest

    def digest(index: FileIndex) -> str | None:
        # The globs themselves are not content: one that matched nothing changes nothing.
        index = copy.copy(index)
        index.exclude = ()
        return index_digest(index)

    first = digest(a)
    return first is not None and first == digest(b)


_WORD = re.compile(r"[\w-]+")
# File names too common to say which file a word means: the folder has to be named as well.
_COMMON_STEMS = frozenset({
    "app", "base", "cli", "client", "common", "config", "core", "helper", "helpers", "index",
    "init", "lib", "main", "readme", "run", "server", "setup", "test", "tests", "types", "util",
    "utils",
})
# Files that say what the ones around them are (a skill, a plugin, a package, a hook's script).
_MANIFEST_SUFFIXES = (".json", ".toml", ".cfg", ".pth")
_MANIFEST_MAX_CHARS = 64 * 1024
_PROSE_SUFFIXES = (".md", ".mdx", ".rst", ".txt", ".adoc", ".html")


def _changed_and_linked(first: FileIndex, full: FileIndex) -> list[IndexedFile]:
    """The files of ``full`` that ``first`` does not have or reads another way, and what a rule
    could read together with them: every file linked to one of them by name, directly or through
    others, the files around a manifest among them, and the component's manifests."""

    def key(index: FileIndex, f: IndexedFile) -> tuple[object, ...]:
        return (f.relpath, f.run_as, f.agent_read, f.relpath in index.install_scripts)

    known = {key(first, f) for f in first.files}
    changed = [f for f in full.files if key(full, f) not in known]
    around = {_place(f.relpath) for f in changed if _is_manifest(f)}
    named: dict[str, list[tuple[str, IndexedFile]]] = {}
    for f in full.files:
        stem, folder = _name_of(f.relpath)
        named.setdefault(stem, []).append((folder, f))
    # Per file, the file names its text holds; per file name, the files whose text holds it.
    words = {f.relpath: set(_WORD.findall(f.text.lower())) for f in full.files}
    naming: dict[str, list[IndexedFile]] = {}
    for f in full.files:
        for stem in words[f.relpath] & named.keys():
            naming.setdefault(stem, []).append(f)

    taken = {f.relpath for f in full.files
             if _is_manifest(f) or any(f.relpath.startswith(place) for place in around)}
    todo = list(changed)
    taken.update(f.relpath for f in changed)
    while todo:
        f = todo.pop()
        if f.suffix in _PROSE_SUFFIXES and not is_instruction_file(f):
            continue  # a README names every file and links none
        stem, folder = _name_of(f.relpath)
        linked = [g for g in naming.get(stem, ()) if not folder or folder in words[g.relpath]]
        for said in words[f.relpath] & named.keys():
            linked += [g for place, g in named[said] if not place or place in words[f.relpath]]
        for g in linked:
            if g.relpath not in taken:
                taken.add(g.relpath)
                todo.append(g)
    return [f for f in full.files if f.relpath in taken]


def _is_manifest(f: IndexedFile) -> bool:
    return is_instruction_file(f) or f.name.lower() == "setup.py" or (
        f.suffix in _MANIFEST_SUFFIXES and len(f.text) <= _MANIFEST_MAX_CHARS)


def _place(relpath: str) -> str:
    """The folder a manifest speaks for, with a trailing "/" ("" for the root): its own, or the
    one above for a manifest in a dot folder (``.claude-plugin/plugin.json``)."""
    parts = relpath.split("/")[:-1]
    while parts and parts[-1].startswith("."):
        parts.pop()
    return "/".join(parts) + "/" if parts else ""


def _name_of(relpath: str) -> tuple[str, str]:
    """(stem, folder that must be named too or ""), lower case."""
    parts = relpath.lower().split("/")
    stem = parts[-1].lstrip(".").split(".")[0]
    folder = parts[-2].strip(".") if len(parts) > 1 else ""
    if folder and stem in ("__init__", "index"):
        return folder, ""
    return stem, folder if stem in _COMMON_STEMS else ""


def _merged(part: ScanResult, first: ScanResult) -> ScanResult:
    """One scanner's result over all files: what it found in the partial scan, then what the first
    scan had beyond that. The order puts the excluded files' evidence before the cap."""
    from skilltotal.scanners.base import ScanResult

    before = {f.id: f for f in first.findings}
    findings: list[Finding] = []
    for f in part.findings:
        old = before.pop(f.id, None)
        if old is not None:
            known = set(old.evidence)
            new = [e for e in f.evidence if e not in known]
            f = replace(f, evidence=[*new, *old.evidence])
        findings.append(f)
    findings.extend(before.values())
    return ScanResult(
        findings=findings,
        needs_review=[*part.needs_review, *first.needs_review],
        regex_only_files=sorted({*part.regex_only_files, *first.regex_only_files}),
        unfinished_files=sorted({*part.unfinished_files, *first.unfinished_files}),
    )


def _left_out(root: Path, report: Report, hiding: Hiding,
              exclude: Sequence[str], limits: ReadLimits) -> tuple[int, frozenset[str]]:
    """How many files the config's globs take out of the scan, and those of them past the bound,
    which stay unread."""
    from skilltotal import engine

    if not hiding.exclude:
        return 0, frozenset()
    published = report.component.type in engine._PUBLISHED_PACKAGE_TYPES
    sizes: dict[str, int] = {}
    for path in FileIndex._walk(root, tuple(exclude), skip_build_output=not published):
        rel = path.relative_to(root).as_posix()
        if _matches_any(rel, hiding.exclude):
            try:
                size = path.stat().st_size
            except OSError:
                size = 0
            if size > size_limit(rel, limits):
                # Of larger code and instructions the two ends are read; other data is only named.
                parts = path.suffix.lower() in PARTS_SUFFIXES or is_instruction_path(rel)
                size = 2 * MAX_PART_BYTES if parts else 0
            sizes[rel] = size
    if len(sizes) <= MAX_FILES and sum(sizes.values()) <= MAX_BYTES:
        return len(sizes), frozenset()
    declared = {*engine._install_script_files(root), *engine._entry_point_files(root),
                *engine._python_entry_point_files(root)}
    order = sorted(sizes, key=lambda rel: (
        rel not in declared and not is_instruction_path(rel), sizes[rel], rel))
    unread: set[str] = set()
    files = used = 0
    for rel in order:
        size = sizes[rel]
        if size and not FileIndex._large_text(root / rel):
            continue  # an image or another binary: read by no scanner
        if files >= MAX_FILES or used + size > MAX_BYTES:
            unread.add(rel)
            continue
        files += 1
        used += size
    return len(sizes), frozenset(unread)


def find_hidden(
    root: Path, report: Report, hiding: Hiding, first: FirstScan, *,
    exclude: Sequence[str] = (), suppress: set[str] | None = None, inline_ignores: bool = False,
    progress: Callable[[str], None] | None = None, limits: ReadLimits = DEFAULT_LIMITS,
) -> dict[str, Any] | None:
    """What ``hiding`` keeps out of ``report``, the analysis of the folder ``root`` that filled
    ``first``; None when nothing. ``exclude`` and ``suppress`` are the person's own (flags), which
    stay applied, as are the ``limits`` of the first analysis. The result is the report's
    ``metadata.config_hidden``."""
    from skilltotal.engine import analyze_directory

    root = Path(root).expanduser().resolve()
    excluded, unread = 0, frozenset[str]()
    failed = False
    full: Report | None = None
    try:
        excluded, unread = _left_out(root, report, hiding, exclude, limits)
        full = analyze_directory(
            root, copy.copy(report.component), suppress=suppress, exclude=exclude,
            inline_ignores=inline_ignores, progress=progress, scan_cache=first, unread=unread,
            limits=limits,
        )
    except Exception:  # noqa: BLE001 - a file the config excludes must not fail the scan it is out of
        failed = True
    rules = _hidden_rules(report, full, hiding) if full is not None else []
    if not rules and not unread and not failed:
        return None
    risk = [r for r in rules if r["threat_class"] != ThreatClass.CAPABILITY.value]
    hidden: dict[str, Any] = {
        "config": hiding.path,
        "findings": len(risk),
        "capabilities": len(rules) - len(risk),
        "malicious_indicators": sum(
            r["threat_class"] == ThreatClass.MALICIOUS_INDICATOR.value for r in risk),
        "excluded_files": excluded,
        "unchecked_files": excluded if failed else len(unread),
        "complete": not failed and not unread,
        "rules": rules[:MAX_RULES],
    }
    if risk:
        hidden["highest_severity"] = max(
            (Severity(r["severity"]) for r in risk), key=lambda s: s.rank).value
    return hidden


def _hidden_rules(report: Report, full: Report, hiding: Hiding) -> list[dict[str, Any]]:
    """The findings of ``full`` beyond those of ``report``, malicious indicators first."""
    from skilltotal.combinations import COMBINATIONS

    combined = {c.id for c in COMBINATIONS}
    shown = {f.id: Counter(fingerprint(f.id, e) for e in f.evidence) for f in report.findings}
    out: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    for f in full.findings:
        if f.id in shown and f.id in combined:
            continue  # it still fires; only the inputs it quotes differ
        left = Counter(shown.get(f.id, Counter()))
        hidden: list[Evidence] = []
        for e in f.evidence:
            fp = fingerprint(f.id, e)
            if left[fp] > 0:
                left[fp] -= 1
            else:
                hidden.append(e)
        if not hidden:
            continue
        order = (
            f.threat_class is ThreatClass.CAPABILITY,
            f.threat_class is not ThreatClass.MALICIOUS_INDICATOR, -f.severity.rank, f.id)
        out.append((order, {
            "id": f.id,
            "title": f.title,
            "severity": f.severity.value,
            "threat_class": f.threat_class.value,
            "hidden_by": sorted({by for e in hidden for by in _ways(f.id, e, hiding)}),
            "occurrences": len(hidden),
            "evidence": [e.to_dict() for e in hidden[:MAX_EVIDENCE]],
        }))
    return [rule for _order, rule in sorted(out, key=lambda item: item[0])]


def _ways(rule_id: str, evidence: Evidence, hiding: Hiding) -> Iterable[str]:
    """Which keys of the config hide this occurrence; none for a finding that is only gone
    because one it is built from is."""
    if hiding.exclude and _matches_any(evidence.file.split("!/")[0], hiding.exclude):
        yield "exclude"
    if rule_id in hiding.ignore:
        yield "ignore"
    if rule_id in hiding.policy:
        yield "policy"
    if fingerprint(rule_id, evidence) in hiding.baseline:
        yield "baseline"


def is_notable(hidden: dict[str, Any]) -> bool:
    """Whether the verdict has to say so: a malicious indicator or a risk of medium severity or
    above is hidden, or not everything the config excludes was checked."""
    return bool(
        hidden["malicious_indicators"] or not hidden["complete"]
        or hidden.get("highest_severity") in ("medium", "high", "critical"))


def describe(hidden: dict[str, Any]) -> str:
    """One line: how much the config hides, the highest level of it, and how to see it."""
    parts = []
    count = hidden["findings"]
    if count:
        top = ("a malicious indicator" if hidden["malicious_indicators"]
               else f"{hidden['highest_severity']} severity")
        parts.append(f"hides {count} finding{'s' if count != 1 else ''}, the highest {top}")
    if hidden["unchecked_files"]:
        parts.append(f"excludes {hidden['excluded_files']} file(s), "
                     f"{hidden['unchecked_files']} of them not checked")
    elif not hidden["complete"]:
        parts.append("changes the result in a way that could not be checked")
    if not parts:
        parts.append(f"hides {hidden['capabilities']} capability finding(s), not scored")
    return (f"{hidden['config']} of the current folder {' and '.join(parts)} "
            "(--no-config shows the full result)")


_REASSURING = ("No significant risks", "No malicious indicators", "Low risk")


def add_to_report(report: Report, hidden: dict[str, Any]) -> None:
    """Record ``hidden`` in the metadata and, when it is notable, in the verdict's headline. The
    level, the score and the findings stay those of the config the scan applied."""
    report.metadata["config_hidden"] = hidden
    if not is_notable(hidden):
        return
    label = "Findings hidden" if hidden["findings"] else "Partially analyzed"
    said = f"{label} - {describe(hidden)}"
    headline = str(report.verdict.get("headline", ""))
    if headline and not headline.startswith(_REASSURING):
        said = f"{headline}. {said}"
    report.verdict["headline"] = said
