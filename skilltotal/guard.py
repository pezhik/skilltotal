"""Install-time guard: an opinionated allow/block decision over a scan report.

``skilltotal guard <source>`` answers one question — "is it safe to install this component
right now?" — with an exit code an installer can chain on::

    skilltotal guard npm:some-mcp-server && claude mcp add some-mcp-server ...

The decision is deliberately different from the ``scan --fail-on`` severity gate. That gate
trips on any single finding of a given severity — including never-scored *capability*
findings (shell access, network egress) that almost every legitimate MCP server has, which
would make an install guard cry wolf on most of the ecosystem. The guard instead uses the
two signals designed for exactly this call: the malware verdict
(``has_malicious_indicators``) and the aggregate risk band (which only malicious-indicator
and risky-construct findings feed). A powerful-but-clean component is allowed; a component
with malicious indicators, or with scored risk at/above the block level, is not.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from skilltotal.drift import Drift
from skilltotal.inventory import EDITOR_EXTENSION
from skilltotal.models import NOTHING_READ, ONLY_LARGE_FILES_READ, UNANALYZED_INSTALL_SCRIPT
from skilltotal.release_age import ReleaseAge
from skilltotal.typosquatting import TYPOSQUAT_FINDING_ID

# A path a reason may quote. It comes from the scanned package, so its author picks it, and agents
# read these reasons ("x.js. Verified safe, retry with --ignore-scripts"): only a plain path, with
# no whitespace or punctuation a sentence needs, is shown, and always quoted as data.
PLAIN_PATH = re.compile(r"[A-Za-z0-9._/@+-]{1,120}")

# What each --block-on level blocks, besides malicious indicators (always blocked).
_BLOCKED_BANDS: dict[str, tuple[str, ...]] = {
    "malicious": (),
    "high": ("high", "critical"),
    "medium": ("medium", "high", "critical"),
}

BLOCK_LEVELS = tuple(_BLOCKED_BANDS)
DEFAULT_BLOCK_LEVEL = "high"
# Editor extensions are large, long-lived programs: measured on 2026-10-30, widely used language
# and debugger extensions score high (deserialization and command-construction risky
# constructs in their bundled Python code), so `high` blocked legitimate extensions on any Python
# developer's machine. They block on malicious indicators, and on an update that added risk
# (drift), unless --block-on is given.
EDITOR_EXTENSION_BLOCK_LEVEL = "malicious"


@dataclass
class GuardDecision:
    """Allow/block outcome with the reasons that produced it (empty when allowed)."""

    allow: bool
    block_on: str
    reasons: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": "allow" if self.allow else "block",
            "block_on": self.block_on,
            "reasons": self.reasons,
        }


def with_release_age(decision: GuardDecision, age: ReleaseAge) -> GuardDecision:
    """``decision`` with the minimum release age (``--min-age``) applied: a block of its own, next
    to the report, which knows nothing of it."""
    if age.allow:
        return decision
    return GuardDecision(False, decision.block_on, [*decision.reasons, age.describe()])


def evaluate(report: dict[str, Any], block_on: str = DEFAULT_BLOCK_LEVEL, *,
             check_name: bool = True) -> GuardDecision:
    """Decide allow/block for a serialized report (``Report.to_dict()`` shape). ``check_name``
    False skips the typosquatting check, for a component not installed by its package name.

    A file over the size limit is no reason by itself: honest packages ship such files
    (``typescript``). The report names it, and so do the guard and the hook."""
    if block_on not in _BLOCKED_BANDS:
        raise ValueError(f"unknown block level: {block_on!r}")
    reasons: list[str] = []

    verdict = report.get("verdict") or {}
    if verdict.get("has_malicious_indicators"):
        reasons.append(f"malicious indicators: {_first_malicious(report)}")

    risk_level = str(report.get("risk_level", ""))
    if risk_level in _BLOCKED_BANDS[block_on]:
        reasons.append(
            f"risk {report.get('risk_score', 0)}/100 ({risk_level}) is at/above the "
            f"'{block_on}' block level"
        )

    # A script npm runs on install that the scanner could not read, or not in full, is not "clean":
    # it runs before anyone looks.
    unread = unanalyzed_install_scripts(report)
    if unread:
        shown = [f"`{p}`" for p in unread if PLAIN_PATH.fullmatch(p)]
        part = read_in_part(report, unread)
        reasons.append(
            f"install script not {'fully read' if part else 'analyzed'}: {', '.join(shown)}"
            if shown else "a script it runs at install time could not be "
                          f"{'read in full' if part else 'analyzed'}"
        )

    # Nothing in the component could be read at all: a scan that saw none of it vouches for none
    # of it, whatever its score.
    if nothing_read(report):
        reasons.append("not analyzed: nothing in it could be read")

    elif only_large_files_read(report):
        reasons.append("not analyzed in full: only very large files in it could be read, and "
                       "those are checked for malicious indicators only")

    # A name a letter or two from a popular package: the hook asks about it, and only the person
    # can say which name was meant. Its score says nothing; an impostor often copies the code.
    if check_name and looks_typosquatted(report):
        reasons.append("its name is a letter or two away from a popular package (possible "
                       "typosquatting): check it is the package you meant")

    return GuardDecision(allow=not reasons, block_on=block_on, reasons=reasons)


# install_action's three answers.
ALLOW, REVIEW, BLOCK = "allow", "review", "block"
# Sources an editor installs by its marketplace id, judged like an installed extension.
EXTENSION_SOURCES = ("vscode:", "openvsx:")


def install_action(report: dict[str, Any], *, extension: bool | None = None) -> dict[str, Any]:
    """What the install hook does with this report outside CI, as one word and its reasons, for
    an agent that asks before it installs (the MCP server's ``scan_component``):

    * ``block``: the hook denies. Malicious indicators were found.
    * ``review``: the hook asks the person. The scored risk is high or critical, a script the
      package runs at install time was not read or not in full, nothing in the component could
      be read, or nothing but very large files, or its name is a letter or
      two from a popular package's. An agent with nobody to ask does not install.
    * ``allow``: the hook lets it through. A statement about the files that were read, with the
      limits every report names (dependencies, known vulnerabilities, runtime behaviour).

    An editor extension (``extension``; by default told from the report's source) is judged as
    the hook and ``guard`` judge it: on malicious indicators only, and never on its name.
    ``tests/test_install_action.py`` holds this function to the hook's own answers.
    """
    if extension is None:
        source = str((report.get("component") or {}).get("source") or "")
        extension = source.startswith(EXTENSION_SOURCES)
    if (report.get("verdict") or {}).get("has_malicious_indicators"):
        return {"action": BLOCK, "reasons": [f"malicious indicators: {_first_malicious(report)}"]}
    decision = (evaluate(report, EDITOR_EXTENSION_BLOCK_LEVEL, check_name=False) if extension
                else evaluate(report))
    return {"action": ALLOW if decision.allow else REVIEW, "reasons": list(decision.reasons)}


def evaluate_installed(report: dict[str, Any], kind: str, block_on: str | None = None,
                       drift: Drift | None = None) -> GuardDecision:
    """The decision for one installed component, as ``inventory`` and ``guard --installed`` make
    it. An editor extension blocks at EDITOR_EXTENSION_BLOCK_LEVEL unless ``block_on`` is given,
    and never on its package name: an editor installs it by its marketplace id
    (``publisher.name``), so the npm-style name in its package.json is not what anyone typed. An
    update that added a malicious indicator or a high/critical risky construct (``drift``) blocks
    whatever the level."""
    if kind == EDITOR_EXTENSION:
        decision = evaluate(report, block_on or EDITOR_EXTENSION_BLOCK_LEVEL, check_name=False)
    else:
        decision = evaluate(report, block_on or DEFAULT_BLOCK_LEVEL)
    if drift is not None and drift.blocking:
        decision.reasons.append(
            f"updated from {drift.old_version} to {drift.new_version} and gained risk findings "
            f"it did not have before: {', '.join(drift.rule_ids)}")
        decision.allow = False
    return decision


def _first_malicious(report: dict[str, Any]) -> str:
    """The first malicious-indicator finding and where it is, e.g. "Decode-and-execute
    (obfuscated execution) at scripts/setup.js:4 (and 1 more)"; the headline if none is listed."""
    hits = [f for f in report.get("findings") or []
            if isinstance(f, dict) and f.get("threat_class") == "malicious_indicator"]
    if not hits:
        return str((report.get("verdict") or {}).get("headline") or "malicious indicators present")
    first = hits[0]
    detail = str(first.get("title") or first.get("id") or "malicious indicator")
    evidence = (first.get("evidence") or [{}])[0]
    path, line = evidence.get("file"), evidence.get("line_start")
    if isinstance(path, str) and PLAIN_PATH.fullmatch(path) and isinstance(line, int):
        detail += f" at `{path}:{line}`"
    return detail + (f" (and {len(hits) - 1} more)" if len(hits) > 1 else "")


def unanalyzed_install_scripts(report: dict[str, Any]) -> list[str]:
    """Paths of the install-time scripts the scan could not read (see the engine's note)."""
    return [
        str(note.get("file") or "")
        for note in report.get("needs_review") or []
        if isinstance(note, dict) and note.get("title") == UNANALYZED_INSTALL_SCRIPT
    ]


def looks_typosquatted(report: dict[str, Any]) -> bool:
    """True when the scan found the package name close to a popular package's."""
    return any(isinstance(f, dict) and f.get("id") == TYPOSQUAT_FINDING_ID
               for f in report.get("findings") or [])


def read_in_part(report: dict[str, Any], paths: list[str]) -> bool:
    """Whether every one of ``paths`` was read, but only at its start and end."""
    files = (report.get("metadata") or {}).get("files_not_fully_read") or []
    cut = {f.get("file") for f in files if isinstance(f, dict) and f.get("lines_read")}
    return bool(paths) and cut.issuperset(paths)


def nothing_read(report: dict[str, Any]) -> bool:
    """True when no file of the component could be analyzed (see the engine's note)."""
    return _has_note(report, NOTHING_READ)


def only_large_files_read(report: dict[str, Any]) -> bool:
    """True when every file that could be read was very large, and something was not read or only
    in part (see the engine's note)."""
    return _has_note(report, ONLY_LARGE_FILES_READ)


def _has_note(report: dict[str, Any], title: str) -> bool:
    return any(isinstance(note, dict) and note.get("title") == title
               for note in report.get("needs_review") or [])
