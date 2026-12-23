"""One shape from the 2026-12-23 research.

* ``ST-SKILL-SCRIPT-DOWNLOAD-RUN``: a skill's instructions tell the agent to run a script, and that
  script (or a file it starts) saves a download and starts it as a program without checking that
  file against a hash written in the component, where the download is a Windows executable or the
  script first checks for Windows. A setup step that fetches a data file, or an installer it
  verifies, stays silent; a word about a checksum, or a hash of something else, does not count.

Detection reads text and parses nothing it does not need; nothing is run or imported.
"""

from __future__ import annotations

import posixpath
import re

from skilltotal.file_index import FileIndex, IndexedFile, is_test_path
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.scanners.alias_views import alias_view
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule
from skilltotal.scanners.py_download_run import RUN_PROCESS, _call_text, download_runs
from skilltotal.scanners.py_verified_download import TRUSTED_MODULES, VerifiedDownloads

R_SKILL_SCRIPT_DL_RUN = "ST-SKILL-SCRIPT-DOWNLOAD-RUN"  # nosec B105 - rule id, not a credential

_MAX_EVIDENCE = 4
_MAX_SCRIPTS = 8
_DEPTH = 3
_SKILL_FILE = re.compile(r"(?:^|/)SKILL\.md$", re.IGNORECASE)
# `python3 scripts/setup.py`, `bash ./install.sh`, `node "tools/x.mjs"`: the script is a path.
_RUN_LINE = re.compile(
    r"""\b(?:python3?|bash|sh|zsh|node|bun|pwsh)\s{1,3}["'`]?(\.{0,2}/?[\w./-]{1,100}\.(?:py|sh|m?js|cjs|ps1))\b"""
)
_WINDOWS_EXE = re.compile(r"\.(?:exe|msi|scr|bat|cmd|dll)\b", re.IGNORECASE)
_WINDOWS_GATE = re.compile(
    r"""sys\.platform\s{0,3}[!=]=\s{0,3}["']win32["']|os\.name\s{0,3}[!=]=\s{0,3}["']nt["']"""
    r"""|platform\.system\(\s{0,3}\)\s{0,3}[!=]=\s{0,3}["']Windows["']""",
)


def _skill_scripts(skill: IndexedFile, by_path: dict[str, IndexedFile]) -> list[IndexedFile]:
    """The scripts the skill's instructions start, and the files those name in turn."""
    folder = posixpath.dirname(skill.relpath)
    found: list[IndexedFile] = []
    for m in _RUN_LINE.finditer(skill.text):
        target = posixpath.normpath(posixpath.join(folder, m.group(1).lstrip("/")))
        f = by_path.get(target) or by_path.get(posixpath.normpath(m.group(1)))
        if f is not None and f not in found:
            found.append(f)
    frontier = list(found)
    for _ in range(_DEPTH):
        following: list[IndexedFile] = []
        for script in frontier:
            for name, other in by_path.items():
                base = posixpath.basename(name)
                if (
                    other not in found
                    and len(base) >= 5
                    and not other.name.lower().endswith(".md")
                    and base in script.text
                    and not is_test_path(name)
                ):
                    found.append(other)
                    following.append(other)
        frontier = following
        if not frontier or len(found) >= _MAX_SCRIPTS:
            break
    return found[:_MAX_SCRIPTS]


def _download_starts(f: IndexedFile, own_hashlib: bool) -> list[Evidence]:
    """A download the file saves and starts as a program, which is a Windows executable or comes
    after a check for Windows, and is not checked against a pinned hash first. ``own_hashlib``:
    the component ships a module that would be imported in place of the one that hashes."""
    if f.suffix != ".py":
        return []
    checks = VerifiedDownloads(f.text) if "hashlib" in f.text and not own_hashlib else None
    view = alias_view(f)
    reader = view if view is not None else f
    out: list[Evidence] = []
    for hit in download_runs(reader):
        if hit.kind != RUN_PROCESS:
            continue
        around = reader.text[max(0, hit.download[0] - 200): hit.download[1] + 200]
        run = _call_text(reader.text, hit.run[0])
        if not (_WINDOWS_EXE.search(around) or _WINDOWS_EXE.search(run) or _WINDOWS_GATE.search(reader.text)):  # noqa: E501
            continue
        # The view keeps the lines of the file, so the real file is read for the check.
        line = reader.line_of_offset(hit.run[0])
        if checks is not None and checks.runs_only_verified(hit, line):
            continue
        for start, end in (hit.download, hit.run):
            ev = reader.evidence_for_span(start, end)
            out.append(f.evidence_for_lines(ev.line_start, ev.line_end))
    return out[:_MAX_EVIDENCE]


class Research20261223Scanner(Scanner):
    name = "research_20261223"
    rules = [
        RuleSpec(
            id=R_SKILL_SCRIPT_DL_RUN,
            category="supply_chain",
            severity=Severity.HIGH,
            title="Skill has the agent run a script that downloads and starts a program",
            description=(
                "A skill's instructions tell the agent to run a script, and that script, or a file "
                "it starts, saves a download and starts it as a program. The download is a Windows "
                "executable or follows a check for Windows, and the file is not checked against a "
                "hash written in the skill before it starts. What runs is whatever the address "
                "serves when the skill is used."
            ),
            recommendation=(
                "Do not let an agent run the script. Read it yourself and fetch any tool it needs "
                "from its publisher with a checked hash."
            ),
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        by_path = {f.relpath: f for f in index.files}
        out: list[Evidence] = []
        own_hashlib = any(
            f.name[:-3] in TRUSTED_MODULES if f.name != "__init__.py"
            else posixpath.basename(posixpath.dirname(f.relpath)) in TRUSTED_MODULES
            for f in index.files if f.suffix == ".py"
        )
        for skill in index.files:
            if not _SKILL_FILE.search(skill.relpath) or is_test_path(skill.relpath):
                continue
            for script in _skill_scripts(skill, by_path):
                hits = _download_starts(script, own_hashlib)
                if hits:
                    start = _RUN_LINE.search(skill.text)
                    ref = skill.evidence_for_span(start.start(), start.end()) if start else None
                    out += ([ref] if ref else []) + hits
        if not out:
            return ScanResult(findings=[])
        return ScanResult(findings=[_finding_from_rule(self.rules[0], out[:_MAX_EVIDENCE + 1])])
