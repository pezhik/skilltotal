"""One shape from the 2026-12-10 research: code pushed out of sight by a run of whitespace.

* ``ST-JS-WHITESPACE-HIDDEN-LOADER``: a JavaScript line holds a run of a hundred or more tabs or
  spaces and then code that builds names from escapes or reaches for the ``Function`` constructor
  or ``eval``. In an editor without word wrap the line looks empty; the loader sits far to the
  right of the legitimate code. Aligned trailing comments and deep indentation have no such
  code behind the run. Neither has the column padding of a markdown table kept as a string
  (an embedded reference document): that run and the words after it are table text, and it goes
  to ``needs_review``.

Detection is regex over file text; nothing is run.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from itertools import islice

from skilltotal.file_index import FileIndex, IndexedFile
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.scanners.base import (
    RuleSpec,
    Scanner,
    ScanResult,
    _finding_from_rule,
    aggregated_review,
)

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

# A markdown table kept as a string (`var doc = '| Function | ... |\n| --- | ... |\n...';`, an
# embedded reference document): its cells are padded to a column width with long runs of spaces,
# and the words after a run (`Function`, an escaped letter in Bengali text) are table text.
# A row break is a pipe, a newline (escaped, or real in a template) and a pipe.
_TABLE_ROW_BREAK = re.compile(r"\|(?:\\n|\r?\n)\|")
_MIN_TABLE_ROWS = 2
# The string is the whole value of a declaration or an object property: `var doc =`, `;doc =`,
# `, doc =` or `{ doc:` / `, "doc":` right before it, and `,`, `;`, `}` or the end of the line
# after it. Concatenated (`+`), called on, handed to a call or one branch of a condition, it is
# not read as a stored document.
_STORED_BEFORE = re.compile(
    r"(?:\b(?:var|let|const)\s+|[;,]\s*|^[ \t]*)([A-Za-z_$][\w$]*)\s*=\s*$"
    r"|[{,]\s*(?:([A-Za-z_$][\w$]*)|\"([\w$-]+)\"|'([\w$-]+)')\s*:\s*$",
    re.MULTILINE,
)
_STORED_AFTER = re.compile(r"[ \t]*(?:[,;}]|\r?\n|$)")
# A sink that runs a string, reached with the document's name in its arguments: the stored text
# is then the code, and a run in it is hidden code like any other. Indirect eval counts
# (`(0, eval)(doc)`, `window["eval"](doc)`, `eval.call(null, doc)`).
_RUN_SINK_HEADS = (
    r"\beval|\bFunction|\bsetTimeout|\bsetInterval|\bexecScript|\brunIn\w{0,12}Context"
    r"|\bcompileFunction|\bScript|\bconstructor|\bimport|\bWorker|\b_compile"
)
_RUN_SINK_ARGS = r"\s*(?:[\"'`]\s*\]\s*|\)\s*)?(?:\.\s*(?:call|apply)\s*)?\([^;\n]{0,200}?"
# eval or the Function constructor bound to another name (`const run = eval;`, a bundle's
# `let e=Function;`): a call through that name is a sink too.
_SINK_ALIAS = re.compile(
    r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*=\s*(?:\(\s*0\s*,\s*)?(?:eval|Function)\b\s*\)?\s*[;,\n]"
)


@dataclass
class _FileTables:
    """What one file's markdown table strings were found to be, read once per file."""

    f: IndexedFile
    stored: dict[int, bool] = field(default_factory=dict)  # by the literal's start offset
    views: tuple[str, ...] = ()  # the text, and the text with spliced literals joined
    sink_heads: str = ""  # the sink words, and the names eval / Function are bound to

    def prepare(self) -> None:
        if self.views:
            return
        # Read also with spliced literals joined: `globalThis["ev" + "al"](doc)`.
        folded = self.f.concat_folded_or_none()
        self.views = (self.f.text,) if folded is None else (self.f.text, folded[0])
        aliases = {m.group(1) for v in self.views for m in _SINK_ALIAS.finditer(v)}
        self.sink_heads = "|".join(
            [_RUN_SINK_HEADS, *(rf"(?<![\w$.]){re.escape(a)}" for a in sorted(aliases))]
        )


def _stored_table(tables: _FileTables, span: tuple[int, int]) -> bool:
    """True when the string literal at ``span`` is a markdown table document held in a name that
    no code sink in the file is given."""
    if span[0] in tables.stored:
        return tables.stored[span[0]]
    text = tables.f.text
    start, end = span
    stored = False
    if (
        len(_TABLE_ROW_BREAK.findall(text, start, end)) >= _MIN_TABLE_ROWS
        and _STORED_AFTER.match(text, end)
    ):
        bound = _STORED_BEFORE.search(text, max(0, start - 120), start)
        if bound is not None:
            tables.prepare()
            name = re.escape(next(g for g in bound.groups() if g))
            sink = re.compile(
                rf"(?:{tables.sink_heads}){_RUN_SINK_ARGS}(?<![\w$]){name}(?![\w$])"
            )
            stored = not any(sink.search(v) for v in tables.views)
    tables.stored[span[0]] = stored
    return stored


def _in_stored_table(tables: _FileTables, at: int) -> bool:
    """True when ``at`` is table text of a stored markdown document (not a template's ``${}``
    value, which runs as code)."""
    f = tables.f
    span = f.string_span_at(at)
    if span is None or not _stored_table(tables, span):
        return False
    return not (f.text[span[0]] == "`" and "${" in f.text[span[0]: at])


def _loader_hits(rest: str) -> list[int]:
    return [m.start() for pattern in (_LOADER_WORD, _ESCAPED_NAME) for m in pattern.finditer(rest)]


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
        padded_tables: list[tuple[str, int | None]] = []
        for f in index.files:
            if f.suffix not in _JS_SUFFIXES or len(evidence) >= _MAX_EVIDENCE:
                continue
            text = f.text
            if "\t" * 4 not in text and " " * _MIN_RUN not in text:
                continue
            tables = _FileTables(f)
            for m in islice(_PAD_RUN.finditer(text), _MAX_RUNS):
                end = text.find("\n", m.end(), m.end() + _LINE_REACH)
                rest = text[m.end(): end if end >= 0 else m.end() + _LINE_REACH]
                hits = _loader_hits(rest)
                if not hits:
                    continue
                # Cell padding of a stored markdown table, with every word the rule reads after it
                # in such table text: no code sits behind the run.
                if (
                    text.startswith("|", m.end())
                    and _in_stored_table(tables, m.start())
                    and all(_in_stored_table(tables, m.end() + h) for h in hits)
                ):
                    padded_tables.append((f.relpath, f.line_of_offset(m.end())))
                    continue
                evidence.append(f.evidence_for_span(m.end(), m.end() + min(len(rest), 80)))
                break
        review = []
        if padded_tables:
            review.append(aggregated_review(
                category="obfuscation",
                title="Long whitespace run inside a markdown table string",
                places=padded_tables,
                what=(
                    "runs of 100+ spaces pad the cells of a markdown table kept in a JavaScript "
                    "string, with dynamic-code words only in that table text"
                ),
                advice=(
                    "Check that the string is documentation the package shows or returns and "
                    "that no code evaluates it."
                ),
            ))
        return ScanResult(
            findings=[_finding_from_rule(self.rules[0], evidence)] if evidence else [],
            needs_review=review,
        )
