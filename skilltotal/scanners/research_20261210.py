"""One shape from the 2026-12-10 research: code pushed out of sight by a run of whitespace.

* ``ST-JS-WHITESPACE-HIDDEN-LOADER``: a JavaScript line holds a run of a hundred or more tabs or
  spaces and then code that builds names from escapes or reaches for the ``Function`` constructor
  or ``eval``. In an editor without word wrap the line looks empty; the loader sits far to the
  right of the legitimate code. Aligned trailing comments and deep indentation have no such
  code behind the run.

Detection is regex over file text; nothing is run.
"""

from __future__ import annotations

import re
from itertools import islice

from skilltotal.file_index import FileIndex
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule

R_JS_WS_LOADER = "ST-JS-WHITESPACE-HIDDEN-LOADER"  # nosec B105 - rule id, not a credential

_JS_SUFFIXES = (".js", ".mjs", ".cjs", ".ts")
_MAX_EVIDENCE = 4
_MAX_RUNS = 200
_LINE_REACH = 20000
_MIN_RUN = 100

# A run of tabs/spaces (anchored at its first character so a long run is tried once) followed on
# the same line by something that is not a comment.
_PAD_RUN = re.compile(rf"(?<![ \t])[ \t]{{{_MIN_RUN},}}(?=[^\s/*])")
# What the code behind the run does: the Function constructor, eval, a `constructor` name, escaped
# names (`Function`, `\x63onstructor`) or a child_process require.
_LOADER_WORD = re.compile(
    r"\bFunction\b|\bconstructor\b|\beval\s{0,3}\(|\bchild_process\b|\bnew\s{1,3}Function\b"
)
_ESCAPED_NAME = re.compile(r"(?:\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2})[A-Za-z]")


class Research20261210Scanner(Scanner):
    name = "research_20261210"
    rules = [
        RuleSpec(
            id=R_JS_WS_LOADER,
            category="obfuscation",
            severity=Severity.HIGH,
            title="Dynamic-code loader hidden behind a run of whitespace on a code line",
            description=(
                "A JavaScript line starts or continues, after a hundred or more tabs or spaces, "
                "with code that uses the Function constructor, eval, escaped identifier names or "
                "child_process. The run pushes the code out of view in an editor or a diff, so a "
                "reviewer sees only the lines before it. Ordinary indentation and aligned "
                "comments are much shorter and have no such code behind them."
            ),
            recommendation=(
                "Do not install or run this file. Format it, read what follows the whitespace, "
                "and compare it with the published source of the package."
            ),
            capability=Capability.DYNAMIC_CODE_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=_JS_SUFFIXES,
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        evidence: list[Evidence] = []
        for f in index.files:
            if f.suffix not in _JS_SUFFIXES or len(evidence) >= _MAX_EVIDENCE:
                continue
            text = f.text
            if "\t" * 4 not in text and " " * _MIN_RUN not in text:
                continue
            for m in islice(_PAD_RUN.finditer(text), _MAX_RUNS):
                end = text.find("\n", m.end(), m.end() + _LINE_REACH)
                rest = text[m.end(): end if end >= 0 else m.end() + _LINE_REACH]
                if _LOADER_WORD.search(rest) or _ESCAPED_NAME.search(rest):
                    evidence.append(f.evidence_for_span(m.end(), m.end() + min(len(rest), 80)))
                    break
        return ScanResult(
            findings=[_finding_from_rule(self.rules[0], evidence)] if evidence else []
        )
