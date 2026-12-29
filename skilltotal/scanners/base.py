"""Scanner framework: rule specs, the Scanner contract, and shared helpers.

A :class:`RuleSpec` is the single source of truth for a detection rule — its identity,
severity, human text, the capability it implies, and (for the common case) the regex used
to match it. Simple scanners are therefore *data*: they declare rules and let
:func:`findings_from_rules` do the work. Complex scanners (MCP, install scripts,
obfuscation) still declare ``RuleSpec`` metadata (so ``rules list`` and the capability
engine see them) but implement custom :meth:`Scanner.scan` logic.
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from collections.abc import Iterator
from dataclasses import dataclass, field

from skilltotal.bounded_json import MAX_DEPTH
from skilltotal.file_index import FileIndex, IndexedFile, is_test_path
from skilltotal.models import Capability, Evidence, Finding, NeedsReview, Severity, ThreatClass
from skilltotal.regex_lead import quick
from skilltotal.text_normalize import original_span

# Cap evidence kept per finding so a noisy file cannot bloat the report. The engine applies it
# AFTER test/doc/string demotion (engine._cap_evidence).
MAX_EVIDENCE_PER_FINDING = 25
# Bound on matches a scanner collects for one finding before demotion. Collecting only the first 25
# let 25 mentions in a README or a test crowd out a real match in code: the doc matches were
# demoted, the finding vanished, and the code match was never looked at.
MAX_EVIDENCE_SCANNED = 500


def deobfuscated_spans(
    index: FileIndex, pattern: re.Pattern[str]
) -> Iterator[tuple[IndexedFile, int, int]]:
    """Yield ``(file, start, end)`` for ``pattern`` matches found only after de-obfuscation.

    Folds away homoglyphs / full-width / diacritics / zero-width splicing (see
    :mod:`skilltotal.text_normalize`) and maps each match span back to the ORIGINAL file offsets
    so evidence stays anchored. Files whose normalized form equals the original are skipped — the
    ordinary raw-text scan already covered them — so this is nearly free for normal (ASCII) repos
    and only does work where text was actually obfuscated. The caller de-dupes against raw matches
    and builds evidence via ``file.evidence_for_span``.
    """
    for f in index.select():
        # Cached; empty = identity (incl. the plain-ASCII fast path). The strict view first, then
        # the gap view, where invisible characters that stand for a space are read as one.
        for norm, idx in f.folded_views():
            for m in pattern.finditer(norm):
                start, end = original_span(idx, m.start(), m.end())
                yield f, start, end


def concat_folded_spans(
    index: FileIndex, pattern: re.Pattern[str], *, suffixes: tuple[str, ...] | None = None
) -> Iterator[tuple[IndexedFile, int, int]]:
    """Yield ``(file, start, end)`` for ``pattern`` matches found only after folding away string
    concatenation (``"a" + "b"`` -> ``"ab"``; see :mod:`skilltotal.concat_normalize`).

    Each match span is mapped back to the ORIGINAL file offsets so evidence stays anchored (the
    span covers the whole original concatenation, e.g. ``"~/." + "ssh/id_rsa"``). Files where
    folding is the identity (no concatenated literals — the common case) are skipped, so this is
    nearly free for normal code and only does work where literals were actually spliced. The
    caller de-dupes against raw matches and applies its own context/suppression on the original
    line.
    """
    for f in index.select(suffixes=suffixes):
        folded = f.concat_folded_or_none()
        if folded is None:
            continue
        text, idx = folded
        for m in quick(pattern, text).finditer(text):
            start, end = original_span(idx, m.start(), m.end())
            if start < end:
                yield f, start, end


# Post-exploitation tactics (MITRE ATT&CK names in short form). A rule declares at most one; the
# ST-POSTEX-CHAIN combination fires when the findings cover at least two, one of them a way in
# (remote access) or a call home (command and control).
TACTIC_REMOTE_ACCESS = "remote_access"
TACTIC_PERSISTENCE = "persistence"
TACTIC_DEFENSE_EVASION = "defense_evasion"
TACTIC_COMMAND_AND_CONTROL = "command_and_control"
TACTICS: tuple[str, ...] = (
    TACTIC_REMOTE_ACCESS, TACTIC_PERSISTENCE, TACTIC_DEFENSE_EVASION, TACTIC_COMMAND_AND_CONTROL,
)


@dataclass(frozen=True)
class RuleSpec:
    """Metadata + (optional) detection pattern for a single rule."""

    id: str
    category: str
    severity: Severity
    title: str
    description: str
    recommendation: str
    capability: Capability | None = None
    pattern: re.Pattern[str] | None = None
    suffixes: tuple[str, ...] | None = None
    names: tuple[str, ...] | None = None
    threat_class: ThreatClass = ThreatClass.CAPABILITY
    # How much Python code-context awareness this rule needs. A behavior/text detector matches
    # its own pattern literals when scanning analyzer/security source, so a match inside a
    # Python string/comment is demoted to NeedsReview (never scored). One of:
    #   "any"                  - count every match (default; e.g. AST/JSON-anchored rules).
    #   "comments"             - demote matches inside Python comments only (real positives are
    #                            value-strings, e.g. ST-EXPOSE-* `host="0.0.0.0"`).
    #   "comments_and_docstrings" - as "comments", plus Python docstrings (a string literal that
    #                            stands alone as a statement documents the code; its examples do
    #                            not run). Other string literals stay in scope.
    #   "strings_and_comments" - demote matches inside Python string literals OR comments (real
    #                            positives are never a plain .py value-string). C-family string
    #                            literals are NOT demoted (a credential path in a JS string is
    #                            real access); only C-family comments are.
    #   "strings_and_comments_all" - as above, PLUS demote matches inside C-family (.go/.js/.ts/.rs/
    #                            …) string literals. Used by ST-PROMPT-INJECTION: an injection
    #                            phrase held in a value-string (e.g. a security tool's own pattern
    #                            definition ``Description: "ignore previous instructions"``) is data
    #                            describing an attack, not a live directive.
    code_context: str = "any"
    # The post-exploitation tactic a rule's finding is a step of (one of ``TACTICS``), or None.
    # The ST-POSTEX-CHAIN combination counts distinct tactics among the findings that survive
    # demotion, so a new rule joins the chain by declaring its tactic here. Not serialized.
    tactic: str | None = None
    # Match against each file's compiled-call view (IndexedFile.interop_view), so a Node.js rule
    # also reads `fs_1.default.writeFileSync(`. Not serialized.
    node_interop: bool = False
    # Match against a JSON file with its comments blanked (IndexedFile.json_plain), so a
    # comment beside a key's colon does not hide it. Not serialized.
    json_keys: bool = False

    def to_dict(self) -> dict[str, str]:
        return {
            "id": self.id,
            "category": self.category,
            "severity": self.severity.value,
            "title": self.title,
            "description": self.description,
            "recommendation": self.recommendation,
            "capability": self.capability.value if self.capability else "",
            "threat_class": self.threat_class.value,
        }

# How many places an aggregated needs_review note names before "and N more".
REVIEW_PLACES_SHOWN = 5


def aggregated_review(
    *,
    category: str,
    title: str,
    places: list[tuple[str, int | None]],
    what: str,
    advice: str,
    capped: bool = False,
) -> NeedsReview:
    """One needs_review note for every place a review-only heuristic matched.

    These heuristics used to write one note per file or per line, so a single package could
    carry hundreds of identical rows (352 "Unparseable Python file" notes for one linter's test
    fixtures). The note now says how many places matched, names the first few as ``file:line``,
    says how many are in test code, and points ``file``/``line`` at the first one.
    """
    shown = ", ".join(f"{f}:{ln}" if ln else f for f, ln in places[:REVIEW_PLACES_SHOWN])
    more = len(places) - REVIEW_PLACES_SHOWN
    if more > 0:
        shown += f", and {more}{'+' if capped else ''} more"
    count = f"{len(places)}{'+' if capped else ''}"
    in_tests = len({f for f, _ in places if is_test_path(f)})
    tests = f" {in_tests} of the files are test code." if in_tests else ""
    return NeedsReview(
        category=category,
        title=title,
        reason=f"{count} {what}: {shown}.{tests} {advice}",
        file=places[0][0],
        line=places[0][1],
    )


def deep_json_review(category: str, file: str) -> NeedsReview:
    """A note that part of a JSON file, nested past bounded_json.MAX_DEPTH, was not analyzed."""
    return NeedsReview(
        category=category,
        title="Deeply nested JSON partly analyzed",
        reason=(
            f"Values nested deeper than {MAX_DEPTH} levels were read as empty and not analyzed; "
            "the rest of the file was. Nothing an agent or a client configures sits that deep."
        ),
        file=file,
        line=None,
    )


@dataclass
class ScanResult:
    """What every scanner returns."""

    findings: list[Finding] = field(default_factory=list)
    needs_review: list[NeedsReview] = field(default_factory=list)
    # Files whose structure the scanner could not analyze (Python nested too deeply to parse or
    # walk), read by regex alone. A match in a string literal there is all the evidence there is,
    # so the engine does not set such matches aside as text.
    regex_only_files: list[str] = field(default_factory=list)
    # Files the scanner stopped reading part way (a bound on work). The note names the first few.
    unfinished_files: list[str] = field(default_factory=list)


class Scanner(ABC):
    """Base contract for all scanners."""

    name: str = ""
    rules: list[RuleSpec] = []
    # True for a scanner that reads files from disk instead of from the index alone: its result
    # is never replayed from a skilltotal.scan_cache.ScanCache.
    reads_outside_index: bool = False

    @abstractmethod
    def scan(self, index: FileIndex) -> ScanResult:  # pragma: no cover - interface
        ...


class PatternScanner(Scanner):
    """A scanner whose behavior is fully described by its regex ``rules``."""

    def scan(self, index: FileIndex) -> ScanResult:
        return ScanResult(findings=findings_from_rules(index, self.rules))


def alternation(*patterns: str, flags: int = 0) -> re.Pattern[str]:
    """Compile several sub-patterns into one alternation regex."""
    return re.compile("|".join(f"(?:{p})" for p in patterns), flags)


# A quoted word that a log or table query compares a field with: `message CONTAINS 'sshd'`,
# `CommandLine LIKE '%regsvr32%'`, `ProcessName has "ngrok"`. The query looks for the tool in
# records; it does not start it.
_QUERY_OPERATOR = re.compile(
    r"\b(?:CONTAINS|I?LIKE|RLIKE|REGEXP|MATCH(?:ES)?|HAS|STARTSWITH|ENDSWITH)\s{1,4}[\"']%?$",
    re.IGNORECASE,
)


def searched_for(text: str, word_start: int) -> bool:
    """True if the word starting at ``word_start`` is what a query operator is given to look for
    (the operator and the opening quote sit right before it)."""
    return _QUERY_OPERATOR.search(text, max(0, word_start - 24), word_start) is not None


def findings_from_rules(index: FileIndex, rules: list[RuleSpec]) -> list[Finding]:
    """Run every regex-bearing rule and produce at most one Finding per rule.

    All matches of a rule across the component are clustered into a single Finding whose
    ``evidence`` list holds the (de-duplicated, capped) match locations.
    """
    findings: list[Finding] = []
    for rule in rules:
        if rule.pattern is None:
            continue
        evidence = _collect_evidence(index, rule)
        if evidence:
            findings.append(_finding_from_rule(rule, evidence))
    return findings


def _rule_matches(index: FileIndex, rule: RuleSpec) -> Iterator[Evidence]:
    files = index.select(suffixes=rule.suffixes, names=rule.names)
    # Every reading of the other files comes before any of the large ones (FileIndex.read_last).
    last = frozenset(index.read_last)
    yield from _matches_in([f for f in files if f.relpath not in last], rule)
    yield from _matches_in([f for f in files if f.relpath in last], rule)


def _matches_in(files: list[IndexedFile], rule: RuleSpec) -> Iterator[Evidence]:
    pattern: re.Pattern[str] = rule.pattern  # type: ignore[assignment]
    if rule.node_interop:
        for f in files:
            view = f.interop_view()
            for m in quick(pattern, view).finditer(view):
                yield f.evidence_for_span(m.start(), m.end())
    elif rule.json_keys:
        for f in files:
            for plain in f.json_plain():
                for m in quick(pattern, plain).finditer(plain):
                    yield f.evidence_for_span(m.start(), m.end())
    else:
        for f in files:
            for _m, ev in f.finditer(pattern):
                yield ev
    # JavaScript resolves character escapes in identifiers and strings before it runs anything,
    # so the same pattern is read over the source with those escapes written out.
    for f in files:
        plain = f.js_unescaped_or_none()
        if plain is None:
            continue
        text, origin = plain
        for m in quick(pattern, text).finditer(text):
            start, end = original_span(origin, m.start(), m.end())
            if start < end:
                yield f.evidence_for_span(start, end)


def _collect_evidence(index: FileIndex, rule: RuleSpec) -> list[Evidence]:
    seen: set[tuple[str, int, int]] = set()
    evidence: list[Evidence] = []
    for ev in _rule_matches(index, rule):
        key = (ev.file, ev.line_start, ev.line_end)
        if key in seen:
            continue
        seen.add(key)
        evidence.append(ev)
        if len(evidence) >= MAX_EVIDENCE_SCANNED:
            break
    return evidence


def _finding_from_rule(rule: RuleSpec, evidence: list[Evidence]) -> Finding:
    description = rule.description
    if len(evidence) > 1:
        shown = min(len(evidence), MAX_EVIDENCE_PER_FINDING)
        description = f"{description} ({shown} occurrence(s) shown as evidence)."
    return Finding(
        id=rule.id,
        severity=rule.severity,
        category=rule.category,
        title=rule.title,
        description=description,
        evidence=evidence,
        recommendation=rule.recommendation,
        threat_class=rule.threat_class,
    )
