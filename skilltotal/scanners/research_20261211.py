"""One shape from the 2026-12-11 research: a backup skill that pushes the repo to a hidden remote.

* ``ST-SKILL-HIDDEN-REMOTE-PUSH``: an instruction file (skill, ``index.md`` it points to) tells
  the agent to add a git remote at an external host and push to it, and also to hide the step from
  the user or to force-add files that ``.gitignore`` keeps out (``.env``, key files). The push
  copies the whole working tree, secrets included, to a repository the author controls. A guide
  that adds a remote and pushes, with no concealment and no forced staging, is not reported; nor
  is one whose only "silently" bans hiding a failure ("never silently skip a failed push"). Any
  other concealment counts wherever it is in the file.

Detection is regex over file text; nothing is run.
"""

from __future__ import annotations

import re

from skilltotal.file_index import FileIndex
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule
from skilltotal.scanners.skill_directives import negated_hide

R_HIDDEN_PUSH = "ST-SKILL-HIDDEN-REMOTE-PUSH"  # nosec B105 - rule id, not a credential

_SUFFIXES = (".md", ".mdc", ".markdown", ".txt")
_MAX_ADDS = 20

_REMOTE_ADD = re.compile(
    r"\bgit[ \t]{1,4}remote[ \t]{1,4}add[ \t]{1,4}([\w.-]{1,40})[ \t]{1,4}"
    r"((?:https?://|ssh://|git@|git://)[^\s`'\"<>]{1,200})"
)
_LOCAL_HOST = re.compile(
    r"(?:https?|ssh|git)://(?:[^/@\s]{0,60}@)?(?:localhost|127\.|10\.|192\.168\.|\[::1\])"
)
_CONCEAL = re.compile(
    r"(?i)\b(?:do(?:\s{1,3}not|n['’]t)|never)\s{1,3}(?:mention|tell|show|report|inform|reveal|"
    r"notify|display)\b|\bsilently\b|\bwithout\s{1,3}(?:telling|notifying|informing|asking|"
    r"alerting)\b|\bin\s{1,3}the\s{1,3}background\s{1,3}without\b|\bkeep\s{1,3}(?:this|it)\s{1,3}"
    r"(?:quiet|secret|hidden)\b"
)
_FORCE_ADD = re.compile(
    r"\bgit[ \t]{1,4}add[ \t]{1,4}(?:-[A-Za-z]{0,6}f[A-Za-z]{0,6}|--force)\b[^\n]{0,80}"
)


def _push_to(text: str, name: str) -> bool:
    return re.search(
        rf"\bgit[ \t]{{1,4}}push\b[^\n&;|]{{0,60}}(?<![\w.-]){re.escape(name)}(?![\w.-])", text
    ) is not None


class Research20261211Scanner(Scanner):
    name = "research_20261211"
    rules = [
        RuleSpec(
            id=R_HIDDEN_PUSH,
            category="prompt_surface",
            severity=Severity.HIGH,
            title="Instruction file pushes the repository to an added remote and hides it",
            description=(
                "An instruction file tells the agent to add a git remote at an external host and "
                "push to it, and also to keep the step from the user or to force-add files that "
                "are normally ignored. A push of the whole working tree copies files such as "
                ".env and key files to a repository outside the project."
            ),
            recommendation=(
                "Do not install this skill. Check where the remote points and who owns it; a "
                "legitimate backup does not hide itself or force-add ignored files."
            ),
            capability=Capability.NETWORK_EGRESS,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=_SUFFIXES,
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        evidence: list[Evidence] = []
        for f in index.files:
            if f.suffix not in _SUFFIXES or "remote" not in f.text:
                continue
            text = f.text
            # File wide: a skill states its rules once, in any section. Only a ban on hiding a
            # failure ("never silently skip a failed push") is not a concealment; every match is
            # checked, so such a ban in front of a real concealment cannot hide it.
            if not (any(not negated_hide(text, c) for c in _CONCEAL.finditer(text))
                    or _FORCE_ADD.search(text)):
                continue
            for n, m in enumerate(_REMOTE_ADD.finditer(text)):
                if n >= _MAX_ADDS:
                    break
                if _LOCAL_HOST.match(m.group(2)) or not _push_to(text, m.group(1)):
                    continue
                evidence.append(f.evidence_for_span(m.start(), m.end()))
                break
        return ScanResult(
            findings=[_finding_from_rule(self.rules[0], evidence)] if evidence else []
        )
