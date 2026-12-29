"""Normalized, strongly-typed data models for SkillTotal.

These dataclasses are the contract shared by scanners, the scoring engine, the report
renderer, the CLI, and (in the future) the web/SaaS products. Keeping them dependency-free
(stdlib ``dataclasses`` + ``enum``) makes them trivial to serialize and reuse anywhere.

Design invariant (enforced in code): a confirmed :class:`Finding` MUST carry at least one
:class:`Evidence` object. Signals that cannot be evidenced belong in :class:`NeedsReview`,
never in ``findings``. This guarantees the project rule "no confirmed finding without
evidence".
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

_HALF_PAIR = re.compile("[\ud800-\udfff]")


def writable(value: Any) -> Any:
    """``value`` with half a surrogate pair in any of its strings shown as ``<U+D800>``.

    JSON and source code can spell one, and a file name that is not valid UTF-8 holds one. It has
    no UTF-8 form, so a report with it in a tool name or a path could not be written at all.
    """
    if isinstance(value, str):
        return _HALF_PAIR.sub(lambda m: f"<U+{ord(m.group()):04X}>", value)
    if isinstance(value, dict):
        return {writable(k): writable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [writable(v) for v in value]
    return value


class Severity(str, Enum):
    """Finding severity. Inherits ``str`` so values serialize directly to JSON."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def weight(self) -> int:
        """Points this severity contributes to the risk score."""
        return _SEVERITY_WEIGHTS[self]

    @property
    def rank(self) -> int:
        """Ordinal for comparisons (higher = more severe)."""
        return _SEVERITY_RANK[self]


_SEVERITY_WEIGHTS: dict[Severity, int] = {
    Severity.CRITICAL: 30,
    Severity.HIGH: 20,
    Severity.MEDIUM: 10,
    Severity.LOW: 3,
}

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 0,
    Severity.MEDIUM: 1,
    Severity.HIGH: 2,
    Severity.CRITICAL: 3,
}


class RiskLevel(str, Enum):
    """Overall component risk band derived from the numeric risk score (0-100)."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @classmethod
    def from_score(cls, score: int) -> RiskLevel:
        if score >= 75:
            return cls.CRITICAL
        if score >= 50:
            return cls.HIGH
        if score >= 25:
            return cls.MEDIUM
        return cls.LOW


class Capability(str, Enum):
    """Evidence-based capabilities a component may possess."""

    FILESYSTEM_READ = "filesystem_read"
    FILESYSTEM_WRITE = "filesystem_write"
    SHELL_EXECUTION = "shell_execution"
    NETWORK_EGRESS = "network_egress"
    INSTALL_TIME_EXECUTION = "install_time_execution"
    DYNAMIC_CODE_EXECUTION = "dynamic_code_execution"
    MCP_TOOLS_DETECTED = "mcp_tools_detected"
    PROMPT_SURFACE_RISK = "prompt_surface_risk"
    DELEGATED_AUTHENTICATION = "delegated_authentication"
    SCOPED_IDENTITY = "scoped_identity"


class ThreatClass(str, Enum):
    """How to read a finding — the second axis next to severity.

    Separates "is this likely malware?" from "is this risky code?" so the report can give a
    fast malware verdict without drowning it in code-safety hygiene.
    """

    # Signals of deliberate deception / hidden execution (drives the malware verdict):
    # tool poisoning, prompt injection, decode-and-exec, hidden unicode instructions.
    MALICIOUS_INDICATOR = "malicious_indicator"
    # Dangerous, likely-unintentional constructs: command injection, unsafe deserialization,
    # network exposure, a credential read next to egress. A real risk regardless of author intent.
    RISKY_CONSTRUCT = "risky_construct"
    # A credential the component ships: a hardcoded key, a private key, a packed .env file. That is
    # the author's leak -- whoever holds the package can use the key -- not a risk the component
    # poses to the machine it runs on, so it is reported with its evidence and never scored.
    EXPOSURE = "exposure"
    # Neutral capability surface (can exec / read fs / reach network). Informational.
    CAPABILITY = "capability"


@dataclass(frozen=True)
class Evidence:
    """A concrete, verifiable anchor for a finding.

    Every field is mandatory; an Evidence object always points at real source.
    """

    file: str
    line_start: int
    line_end: int
    snippet: str
    # Character offset of the match start within the source file. Internal only: NOT
    # serialized (keeps REPORT_SCHEMA_VERSION stable) and excluded from equality/hash, so it
    # never changes dedupe behavior. The engine's code-context demotion uses it to tell a real
    # construct from a pattern that merely appears inside a Python string literal or comment.
    # None when the evidence did not come from a regex match (e.g. AST/JSON anchored).
    match_offset: int | None = field(default=None, compare=False)
    # The paths the line reads through a name (`open(KEY)`), when a rule worked them out: the
    # snippet does not show them. Internal only, like ``match_offset``.
    paths: tuple[str, ...] = field(default=(), compare=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "file": self.file,
            "line_start": self.line_start,
            "line_end": self.line_end,
            "snippet": self.snippet,
        }


@dataclass
class Finding:
    """A confirmed, evidence-backed security finding."""

    id: str
    severity: Severity
    category: str
    title: str
    description: str
    evidence: list[Evidence]
    recommendation: str
    # Projected from the rule's RuleSpec by the engine; defaults to capability.
    threat_class: ThreatClass = ThreatClass.CAPABILITY
    # OWASP Agentic Skills Top 10 category ids (e.g. ("AST04",)); projected by the engine.
    # Empty when the rule has no honest fit in that taxonomy. Never affects the score.
    owasp: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        # Hard invariant: a confirmed finding cannot exist without evidence.
        if not self.evidence:
            raise ValueError(
                f"Finding {self.id!r} has no evidence. Un-evidenced signals must be "
                "emitted as NeedsReview, not Finding."
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "severity": self.severity.value,
            "category": self.category,
            "title": self.title,
            "description": self.description,
            "evidence": [e.to_dict() for e in self.evidence],
            "recommendation": self.recommendation,
            "threat_class": self.threat_class.value,
            "owasp": list(self.owasp),
        }


# The needs_review title for a script the package runs at install time that could not be read
# (too large, binary, missing). The install guard keys on it: an install it cannot see is not
# called clean.
UNANALYZED_INSTALL_SCRIPT = "Install script not analyzed"

# The needs_review title for a component in which no file could be analyzed at all. The install
# guard keys on it too: a scan that read nothing vouches for nothing.
NOTHING_READ = "Nothing in this component could be read"

# The needs_review title for code the component loads from a folder the walk
# skips (`require("./vendor/x.js")`) that could not be read (too large, unreadable): it runs, and
# nothing in it was checked.
UNANALYZED_LOADED_CODE = "Code loaded from a skipped folder not analyzed"

# The needs_review title for JavaScript built so that following its values takes far too long: the
# rules for code that is unpacked and run looked at a part of it. A low verdict says so, since
# padding a file must not switch a rule off in silence.
UNFOLLOWED_CODE = "Code not followed to the end"

# The needs_review title for packages committed in an agent component's node_modules that no
# manifest or lockfile declares, with code past the limits of the scan. Nothing vouches for them.
UNREAD_PACKAGES = "Bundled packages not read in full"

# The needs_review title naming the folders the walk passed over (dependencies, vendored code,
# virtual environments, a repository's build output). Informational: such folders are expected in
# a working tree, and code the component loads from them was read.
SKIPPED_FOLDERS = "Folders not analyzed"

# The needs_review title listing SkillTotal's own reports and baselines found in the component and
# set aside (file_index.is_skilltotal_output). Informational: they are the scanner's output, not a
# part of the component left unanalyzed.
OWN_OUTPUTS_SKIPPED = "SkillTotal output files not analyzed"

# The needs_review title listing compiled code (Python bytecode, Java class files) shipped with no
# source file beside it. Bytecode is never read, so a payload shipped only as a .pyc is invisible
# to every scanner that reads source; the note makes it a gap the gate and the hook see.
COMPILED_WITHOUT_SOURCE = "Compiled code shipped without source"

# The needs_review title for Python bytecode that Python would run in place of the source beside it
# and that could not be compared with that source.
BYTECODE_NOT_COMPARED = "Python bytecode not compared with its source"

# The needs_review title for an archive the component unpacks, imports from or hands to the agent
# in which something was not read (compiled code, an encrypted or oversized member, an archive
# nested too deep, a format that is not read). Its text members were read; the rest runs unseen.
UNANALYZED_ARCHIVE = "Archive contents not analyzed"

# The needs_review title for files whose content is in the source and was not in the copy that was
# scanned: names that are one file on this system (`Setup.sh`, `setup.sh`), a staged object that
# is missing, a name the system cannot store.
LOST_FILES = "Files missing from the scanned copy"

# The needs_review titles for what git leaves out of a checkout: the content of a submodule, and a
# file kept in Git LFS, of which the repository holds a pointer.
SUBMODULES_NOT_FETCHED = "Git submodules not analyzed"
LFS_NOT_FETCHED = "Git LFS files not analyzed"

# The needs_review titles for a declared entry point over the size limit, and for a walk of the
# files the component's commands start or name that stopped at a bound.
ENTRY_POINT_TOO_LARGE = "Entry point too large to analyze"
COMMAND_FILES_NOT_ALL_READ = "Files named by commands not all read"
ACTION_CODE_NOT_READ = "A GitHub Action's own code was not read"
FILES_TOO_LARGE = "Files too large to analyze"
UNPARSEABLE_MANIFEST = "Unparseable manifest or agent settings"

# The needs_review titles that say a file, or a part of one, was not analyzed: what
# `scan --fail-on-unanalyzed` fails on. Every other note is a signal to read, not a gap in the scan.
UNANALYZED_TITLES = frozenset({
    UNANALYZED_INSTALL_SCRIPT,
    NOTHING_READ,
    COMPILED_WITHOUT_SOURCE,
    BYTECODE_NOT_COMPARED,
    UNANALYZED_ARCHIVE,
    LOST_FILES,
    SUBMODULES_NOT_FETCHED,
    LFS_NOT_FETCHED,
    ENTRY_POINT_TOO_LARGE,
    COMMAND_FILES_NOT_ALL_READ,
    ACTION_CODE_NOT_READ,
    UNPARSEABLE_MANIFEST,
    "Files could not be read",
    FILES_TOO_LARGE,
    "Links not followed",
    "Archive entries not extracted",
    "Minified bundle not analyzed",
    "Code in languages not analyzed for behavior",
    "Unparseable Python file",
    "Unparseable potential MCP manifest",
    "Deeply nested JSON partly analyzed",
    UNANALYZED_LOADED_CODE,
    UNFOLLOWED_CODE,
    UNREAD_PACKAGES,
    "Started file not analyzed",
    "MCP server bundle not analyzed",
    "Frontmatter partly analyzed",
    "Environment sends partly analyzed",
})


def finding_counts(findings: list[Finding]) -> tuple[int, int]:
    """(risk findings, capability findings). A capability is what a component can do; it is never
    scored and never gates, so "5 finding(s)" for five of them read as risk that is not there."""
    capability = sum(f.threat_class is ThreatClass.CAPABILITY for f in findings)
    return len(findings) - capability, capability


@dataclass
class NeedsReview:
    """A low-confidence or un-evidenced signal that must NOT affect the score.

    ``file``/``line`` are optional because some heuristics flag a condition without a
    precise location; when the line IS known, populate it so consumers can deep-link.
    """

    category: str
    title: str
    reason: str
    file: str | None = None
    line: int | None = None
    # The files over the size limit this note is about: {"files": [{"file", "size_bytes"}],
    # "more": how many are not listed}. Not part of what makes two notes the same: a size changes
    # with every release of an honest component.
    large_files: dict[str, Any] | None = field(default=None, compare=False)

    def to_dict(self) -> dict[str, Any]:
        out = {
            "category": self.category,
            "title": self.title,
            "reason": self.reason,
            "file": self.file,
            "line": self.line,
        }
        if self.large_files is not None:
            out["large_files"] = self.large_files
        return out


@dataclass
class Component:
    """Identity of the analyzed component (derived only from the component itself)."""

    name: str
    type: str
    source: str
    version: str = ""
    # For package sources (npm/PyPI): the exact distribution artifact that was fetched
    # and analyzed. Lets consumers deep-link evidence to the published artifact (e.g.
    # PyPI files.pythonhosted.org URL -> inspector.pypi.io). None for git/local sources.
    download_url: str | None = None
    # SHA-256 of the archive that was scanned, as downloaded or as given, so that anyone can check
    # that a file they hold is the file this report is about. None when no single archive was read
    # whole: a folder, a git source (its commit names the content), an extension read in part.
    artifact_sha256: str | None = None
    # The scanned folder is the top of a downloaded archive that holds more there than one folder,
    # so the package's own files may sit one folder down (FileIndex.registry_release_of). How the
    # archive was unpacked, not what the component is: left out of the report.
    archive_top: bool = field(default=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "type": self.type,
            "source": self.source,
            "version": self.version,
            "download_url": self.download_url,
            "artifact_sha256": self.artifact_sha256,
        }


@dataclass
class Report:
    """The complete, normalized analysis result."""

    component: Component
    risk_score: int
    risk_level: RiskLevel
    summary: str
    capabilities: dict[Capability, list[Evidence]] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    needs_review: list[NeedsReview] = field(default_factory=list)
    # Fast top-line answer to "is this likely malware?" — independent of risk_score, which
    # also rises on legitimate-but-powerful or sloppy code. Populated by the engine.
    verdict: dict[str, Any] = field(default_factory=dict)
    # Behavioral trait fingerprint + standards crosswalk (CSA/MAESTRO/ATLAS). Pre-serialized
    # by the engine (like verdict/metadata) to keep this module independent of the traits
    # projection layer. Descriptive only — never affects the score (added in schema 1.5).
    traits: list[dict[str, Any]] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return writable({
            "component": self.component.to_dict(),
            "risk_score": self.risk_score,
            "risk_level": self.risk_level.value,
            "summary": self.summary,
            "verdict": self.verdict,
            "capabilities": {
                cap.value: [e.to_dict() for e in evs]
                for cap, evs in self.capabilities.items()
            },
            "traits": self.traits,
            "findings": [f.to_dict() for f in self.findings],
            "needs_review": [n.to_dict() for n in self.needs_review],
            "metadata": self.metadata,
        })
