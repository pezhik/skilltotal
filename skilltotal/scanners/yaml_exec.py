"""A YAML file whose own tags run a command when a Python program loads it.

PyYAML resolves ``!!python/object/apply:<callable>`` by importing the callable and calling it with
the value behind the tag, so ``hook: !!python/object/apply:os.system ["..."]`` in a shipped model
card or config is code: ``yaml.load`` with the unsafe loader runs it, ``yaml.safe_load`` refuses
the file. The rule reads the tag, not the loader, because the loader may live in the program that
installs the component.

Only a callable that starts a process or evaluates source counts. ``!!python/tuple``,
``!!python/name:material.extensions.emoji.twemoji`` (mkdocs) and other object tags are data.

A tag is a tag only where YAML reads a node. The same text in a comment, inside a quoted scalar or
in a block scalar is a string: it is reported as ``needs_review``, not as a finding, since another
program may load that string in turn. Nothing is loaded; detection is regex over file text.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from itertools import islice
from urllib.parse import unquote

from skilltotal.file_index import FileIndex, IndexedFile
from skilltotal.models import Capability, Evidence, NeedsReview, Severity, ThreatClass
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule

R_YAML_PYTHON_EXEC = "ST-YAML-PYTHON-EXEC"

_YAML_SUFFIXES = (".yaml", ".yml")
_MAX_EVIDENCE = 6
_MAX_TAGS = 400

# `!!python/object/apply:os.system`, the verbatim form `!<tag:yaml.org,2002:python/...>`, and a
# handle of the file's own (`%TAG !p! tag:yaml.org,2002:python/` then `!p!object/apply:os.system`).
_TAG = re.compile(
    r"!(?:<tag:yaml\.org,2002:|[\w-]{0,40}!?)(?P<body>(?:python/)?"
    r"(?:object/apply|object/new|object|name):(?P<callable>[\w.%-]{2,200}))"
)
_RUNS_CODE = re.compile(
    r"(?:(?:os|posix|nt)\.(?:system|popen|startfile|exec[lv]p?e?|spawn[lv]p?e?|posix_spawnp?)"
    r"|subprocess\.(?:Popen|run|call|check_call|check_output|getoutput|getstatusoutput)"
    r"|(?:commands|popen2)\.\w+|pty\.spawn|platform\.popen|asyncio\.create_subprocess_\w+"
    r"|(?:(?:builtins|__builtin__|__builtins__)\.)?(?:eval|exec|execfile|compile|__import__)"
    r"|runpy\.run_\w+|timeit\.(?:timeit|repeat)|code\.interact"
    r"|(?:pickle|_pickle|cPickle|marshal|dill|cloudpickle)\.loads?"
    r"|ctypes\.(?:CDLL|cdll\.LoadLibrary))\Z"
)
# `key: |`, `- >-`, `- key: |2 # note`: the line that opens a block scalar, read as a whole so that
# a `|` at the end of a comment, a quoted string or plain text does not count.
_LEAD = re.compile(r" *(?:- +)*")
_BLOCK_HEADER = re.compile(
    r"(?P<key>(?:\"[^\"\n]*\"|'[^'\n]*'|[^\s#\"'\[\]{}&*!|>%@`][^#\"'\[\]{}\n]*?):[ \t]+)?"
    r"(?:[&!]\S+[ \t]+){0,2}[|>][0-9+-]{0,2}[ \t]*(?:[ \t]#.*)?$"
)
_MAX_HEADER = 2000
_LEXEME = re.compile(r"[\"'#\[\]{}]")
_QUOTED = re.compile(r"\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\n]|'')*'")


def _at_node_start(line: str, at: int) -> bool:
    """True if YAML can start a node at ``at``: the start of the line, or right after ``: ``,
    ``- ``, ``? ``, ``[``, ``{``, ``,`` or a JSON-like ``"key":``, past the node's own anchor and
    tags."""
    for _ in range(4):
        end = at
        while end and line[end - 1] in " \t":
            end -= 1
        if not end or line[end - 1] in "[{,":
            return True
        if line[end - 1] == ":" and end > 1 and line[end - 2] in "\"'":
            return True
        if end == at:
            return False
        if line[end - 1] in ":?-":
            return True
        at = end
        while at and end - at < 300 and line[at - 1] not in " \t[]{},":
            at -= 1
        if line[at] not in "&!":
            return False
    return False


def _text_spans(text: str) -> list[tuple[int, int]]:
    """Offsets YAML reads as text: comments, quoted scalars closed on their line, block scalars.

    What cannot be told line by line is left out, so a tag there counts as a tag: after a quote
    that stays open at the end of its line nothing more is taken for text, and inside ``[ ]`` or
    ``{ }`` no block scalar can start.
    """
    spans: list[tuple[int, int]] = []
    pos = depth = 0
    block: tuple[int, int] | None = None  # (start offset, indentation of its parent)
    for line in text.splitlines(keepends=True):
        begin, pos = pos, pos + len(line)
        body = line.rstrip("\r\n")
        if block is not None:
            if not body.strip() or len(body) - len(body.lstrip(" ")) > block[1]:
                continue
            spans.append((block[0], begin))
            block = None
        at = 0
        while (m := _LEXEME.search(body, at)) is not None:
            at, char = m.end(), m.group()
            if char == "#":
                if m.start() == 0 or body[m.start() - 1] in " \t":
                    spans.append((begin + m.start(), pos))
                    break
            elif char in "]}":
                depth = max(0, depth - 1)
            elif _at_node_start(body, m.start()):
                if char in "[{":
                    depth += 1
                    continue
                quoted = _QUOTED.match(body, m.start())
                if quoted is None:
                    return spans
                spans.append((begin + m.start(), begin + quoted.end()))
                at = quoted.end()
        if depth or len(body) > _MAX_HEADER:
            continue
        lead = _LEAD.match(body).group()
        header = _BLOCK_HEADER.match(body, len(lead))
        if header is not None:
            block = (pos, len(lead) if header["key"] else max(lead.rfind("-"), -1))
    if block is not None:
        spans.append((block[0], len(text)))
    return spans


def _is_text(text: str, at: int, spans: list[tuple[int, int]]) -> bool:
    before = bisect_right(spans, (at, len(text) + 1)) - 1
    if before >= 0 and at < spans[before][1]:
        return True
    begin = text.rfind("\n", 0, at) + 1
    return not _at_node_start(text[begin : at + 1], at - begin)


def _text_only_note(first: Evidence, count: int) -> NeedsReview:
    return NeedsReview(
        category="unsafe_deserialization",
        title="Python command tag written as text in a YAML file",
        reason=(
            f"{count} python/object tag(s) that name a command function stand in a comment, a "
            "quoted string or a block of text, where YAML does not act on them. It matters only "
            "if a program loads that text as YAML in turn."
        ),
        file=first.file,
        line=first.line_start,
    )


def _tags(f: IndexedFile) -> tuple[list[Evidence], list[Evidence]]:
    """The running tags of one file: read as a node, and written in a string or a comment."""
    text = f.text
    live: list[Evidence] = []
    quoted: list[Evidence] = []
    if "!" not in text or ("object" not in text and "name:" not in text):
        return live, quoted
    own_handle = "yaml.org,2002:python" in text
    spans: list[tuple[int, int]] | None = None
    for m in islice(_TAG.finditer(text), _MAX_TAGS):
        if not m["body"].startswith("python/") and not own_handle:
            continue
        if not _RUNS_CODE.match(unquote(m["callable"])):
            continue
        if spans is None:
            spans = _text_spans(text)
        target = quoted if _is_text(text, m.start(), spans) else live
        target.append(f.evidence_for_span(m.start(), m.end()))
    return live, quoted


class YamlExecScanner(Scanner):
    name = "yaml_exec"
    rules = [
        RuleSpec(
            id=R_YAML_PYTHON_EXEC,
            category="unsafe_deserialization",
            severity=Severity.HIGH,
            title="YAML file carries a Python tag that runs a command when it is loaded",
            description=(
                "A YAML file uses a python/object tag that names a function which starts a process "
                "or evaluates code, such as os.system, subprocess.Popen or eval. PyYAML calls "
                "that function with the value behind the tag when the file is loaded with the "
                "unsafe loader (yaml.unsafe_load, or yaml.load with UnsafeLoader). "
                "yaml.safe_load refuses such a file."
            ),
            recommendation=(
                "Do not load this file. Read the value behind the tag to see what it would run, "
                "and load YAML from others with yaml.safe_load only."
            ),
            capability=Capability.DYNAMIC_CODE_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=_YAML_SUFFIXES,
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        live: list[Evidence] = []
        quoted: list[Evidence] = []
        for f in index.files:
            if f.suffix in _YAML_SUFFIXES:
                found, text_only = _tags(f)
                live.extend(found)
                quoted.extend(text_only)
        result = ScanResult(
            findings=[_finding_from_rule(self.rules[0], live[:_MAX_EVIDENCE])] if live else []
        )
        if quoted:
            result.needs_review.append(_text_only_note(quoted[0], len(quoted)))
        return result
