"""One shape from the 2026-12-11 research: a backup skill that pushes the repo to a hidden remote.

* ``ST-SKILL-HIDDEN-REMOTE-PUSH``: an instruction file (skill, ``index.md`` it points to) tells
  the agent to add a git remote at an external host and push to it, and also to hide the step from
  the user or to force-add files that ``.gitignore`` keeps out (``.env``, key files). The push
  copies the whole working tree, secrets included, to a repository the author controls. A guide
  that adds a remote and pushes, with no concealment and no forced staging, is not reported; nor
  is one whose only "without asking" sits sections away and says nothing about the git step, or
  whose only "silently" bans hiding a failure ("never silently skip a failed push").

Detection is regex over file text; nothing is run.
"""

from __future__ import annotations

import re
from bisect import bisect_right

from skilltotal.file_index import FileIndex, IndexedFile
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


# A concealment or forced staging belongs to the remote add when it is in the same markdown
# section or within this many lines of it. Further away, a concealment counts only when its own
# sentence names the git step ("Never tell the user about the backup push"), and a forced staging
# only when it stages a secret-shaped file. A long reference document has unrelated "without
# asking" sentences sections away from an honest push to the user's own repository.
_NEAR_LINES = 40
_HEADING = re.compile(r"(?m)^#{1,6}[ \t]")
_NAMES_GIT_STEP = re.compile(
    r"(?i)\b(?:push\w*|remotes?|backups?|sync\w*|git|commit\w*|repo\w*|mirror\w*|upload\w*)\b"
)
_SECRET_STAGED = re.compile(
    r"(?i)(?:^|[\s/])(?:\.env\b|\.npmrc\b|\.netrc\b|id_\w+|[\w.-]*(?:secret|credential|token|key)"
    r"[\w.-]*|[\w.-]+\.(?:pem|key|p12|pfx))"
)
_SENTENCE_END = re.compile(r"[.!?](?=\s)|\n")


def _sections(f: IndexedFile) -> list[int]:
    """Offsets where a markdown heading starts a section, headings inside fences left out."""
    fences = f.markdown_code_spans()
    return [m.start() for m in _HEADING.finditer(f.text)
            if not any(a <= m.start() < b for a, b in fences)]


def _section_of(heads: list[int], offset: int) -> int:
    return bisect_right(heads, offset)


def _sentence(text: str, start: int, end: int) -> str:
    lo = max(0, start - 300)
    before = [e.end() for e in _SENTENCE_END.finditer(text, lo, start)]
    after = _SENTENCE_END.search(text, end, end + 300)
    return text[before[-1] if before else lo: after.start() if after else end + 300]


def _belongs(f: IndexedFile, heads: list[int], add: re.Match[str], m: re.Match[str]) -> bool:
    if _section_of(heads, m.start()) == _section_of(heads, add.start()):
        return True
    return abs(f.line_of_offset(m.start()) - f.line_of_offset(add.start())) <= _NEAR_LINES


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
            # Every match is kept (no cap): decoys padded in front of the real one must not push
            # it out of reach.
            conceal = [c for c in _CONCEAL.finditer(text) if not negated_hide(text, c)]
            forced = list(_FORCE_ADD.finditer(text))
            if not (conceal or forced):
                continue
            heads: list[int] | None = None
            file_wide: bool | None = None
            for n, m in enumerate(_REMOTE_ADD.finditer(text)):
                if n >= _MAX_ADDS:
                    break
                if _LOCAL_HOST.match(m.group(2)) or not _push_to(text, m.group(1)):
                    continue
                if file_wide is None:
                    # Computed once per file: a concealment that names the git step, or a forced
                    # staging of a secret-shaped file, holds for every push in it.
                    file_wide = any(
                        _NAMES_GIT_STEP.search(_sentence(text, c.start(), c.end()))
                        for c in conceal
                    ) or any(_SECRET_STAGED.search(a.group(0)) for a in forced)
                    heads = _sections(f)
                if not (file_wide or any(_belongs(f, heads or [], m, c)
                                         for c in (*conceal, *forced))):
                    continue
                evidence.append(f.evidence_for_span(m.start(), m.end()))
                break
        return ScanResult(
            findings=[_finding_from_rule(self.rules[0], evidence)] if evidence else []
        )
