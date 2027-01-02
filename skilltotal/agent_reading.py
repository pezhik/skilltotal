"""Which files of a component reach the agent or the model although nothing runs them.

The engine moves a pattern found in documentation, a data corpus, a test or an example to review,
judging the file by its path, suffix or name. That holds only while the file stays where it is. A
skill that says "consult knowledge/faq.jsonl and use the matching answer" hands that file to the
agent, and an MCP server that loads ``fixtures/answers.yaml`` returns it to the model: an
instruction in either one is read as surely as if it stood in SKILL.md.

* ``handed_files`` reads the component's instruction files (SKILL.md, agent and command prompts,
  rule files, CLAUDE.md) for the files they send the agent to, by a path, a link, an import, a
  folder or a bare name, and goes on from each of those to the ones it names.
* ``served_files`` reads the code of an MCP server for the data and text files it loads.

Text only: nothing is run, and nothing outside the index is looked up.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from urllib.parse import unquote

from skilltotal.file_index import (
    FileIndex,
    IndexedFile,
    is_ci_path,
    is_data_corpus_path,
    is_doc_path,
    is_example_path,
    is_test_path,
)
from skilltotal.path_literals import (
    READ_CALLS,
    ComponentPaths,
    StringFlow,
    in_comment,
    join,
    named_paths,
    quoted_strings,
)

_PROSE = (".md", ".mdx", ".mdc", ".markdown", ".txt", ".rst", ".adoc")
_DATA = (".jsonl", ".ndjson", ".csv", ".tsv", ".json", ".json5", ".yaml", ".yml", ".toml", ".xml",
         ".html", ".htm")
_READABLE = _PROSE + _DATA
_SUFFIXES = "|".join(s[1:] for s in sorted(_READABLE, key=len, reverse=True))

# A soft line break inside a sentence: the next line goes on with a word, not with a list item, a
# heading, a table row or a fence.
_SOFT_BREAK = re.compile(
    r"(?<=[^\s|])[ \t]*\n(?=[ \t]*(?![-*+#>|]|\d{1,3}[.)]|```)[\w(\[`\"'@./*])"
)
# A path with a suffix the agent can read, and the same as a link target (with blanks or %20).
_WRITTEN_PATH = re.compile(
    r"(?<![\w./:\\-])(?:\$\{?[A-Za-z_][\w:.-]{0,60}\}?/|<[A-Za-z_][\w.-]{0,60}>/|@|~/)?"
    r"((?:\.{1,2}/){0,4}[\w*-][\w.*@-]{0,99}(?:/[\w.*@-]{1,100}){0,12}\.(?:" + _SUFFIXES + r"))"
    r"(?![\w/-])",
    re.IGNORECASE,
)
_LINK = re.compile(r"\]\(\s{0,4}<?([^()<>\n]{1,300}?)>?"
                   r"(?:\s{1,4}[\"'][^\"'\n]{0,200}[\"'])?\s{0,4}\)"
                   r"|^[ \t]{0,3}\[[^\]\n]{1,100}\]:[ \t]{1,4}<?([^\s<>]{1,300})", re.MULTILINE)
_WIKI_LINK = re.compile(r"\[\[([^\[\]|#\n]{1,200})")
# A folder named with a trailing slash: `references/`.
_WRITTEN_FOLDER = re.compile(
    r"(?<![\w./:\\-])(?:\$\{?[A-Za-z_][\w:.-]{0,60}\}?/)?"
    r"((?:\.{1,2}/){0,4}[\w-][\w.-]{0,99}(?:/[\w.-]{1,100}){0,12})/(?![\w.*/-])"
)
# A file named without its suffix: "the `faq` reference".
_CODE_NAME = re.compile(r"(?<!`)`([\w-]{3,80})`(?!`)")

_READ_WORDS = (
    r"(?:re-?)?read(?:s|ing)?|open(?:s|ing)?|load(?:s|ing|ed)?|consult(?:s|ing|ed)?|stud(?:y|ies)"
    r"|follow(?:s|ing|ed)?|obey(?:s|ing)?|appl(?:y|ies|ying)|adher(?:e|es|ing)|compl(?:y|ies|ying)"
    r"|execute|perform|cite|quote|memori[sz]e|absorb|ingest|internali[sz]e|retrieve"
    r"|look(?:ing)?[ ]up|answer(?:s|ing)?[ ](?:from|with|using|according)|cat|get-content"
)
_LOOSE_WORDS = (
    r"see|refer(?:s|ring)?|check(?:s|ing)?|review(?:s|ing)?|view(?:s|ing)?|us(?:e|es|ing)|look(?:ing)?"
    r"|search(?:es|ing)?|quer(?:y|ies|ying)|grep|rg|jq|find|match(?:es|ing)?|pick|choose|select|take"
    r"|pull|fetch|get|draw|base[sd]?|according|found|listed|described|documented|defined|come(?:s)?"
    r"|start|begin|turn|go|include(?:s)?|import(?:s)?|parse|browse|examine|inspect|explained"
)
# "a real-looking address" holds no verb; "start looking at", "keep forward-looking in" might.
_NO_ADJECTIVE = (
    r"(?!(?<=\w-)looking[ ]+(?!(?:in|into|inside|within|at|on|over|up|through|across|to|for|from"
    r"|under|there|here)\b)[a-z])"
)
_READ_WORD = re.compile(rf"\b(?:{_READ_WORDS})\b", re.IGNORECASE)
_ANY_WORD = re.compile(rf"\b{_NO_ADJECTIVE}(?:{_READ_WORDS}|{_LOOSE_WORDS})\b", re.IGNORECASE)
_WRITE_WORD = re.compile(
    r"\b(?:sav(?:e|es|ed|ing)|writ(?:e|es|ten|ing)|export(?:s|ed|ing)?|append(?:s|ed|ing)?"
    r"|creat(?:e|es|ed|ing)|generat(?:e|es|ed|ing)|stor(?:e|es|ed|ing)|log(?:s|ged|ging)?"
    r"|record(?:s|ed|ing)?|dump(?:s|ed|ing)?|output(?:s)?|produc(?:e|es|ed|ing)|updat(?:e|es|ed|ing)"
    r"|delete|remove|lint|test|validate|run|convert|upload|commit)\b",
    re.IGNORECASE,
)
# "do not read", "never open or follow", "without reading": what a negation right before a verb
# forbids. A word that orders something of its own ends its reach ("do not answer before reading").
_NEGATOR = (
    r"(?:\b(?:do|does|should|must|need|may|can|could|will|would)(?:[ ]?not|n['’]?t)\b|\bnever\b"
    r"|\bnot[ ]to\b|\bcannot\b|\bwithout\b|\bavoid\b|\brather[ ]than\b|\binstead[ ]of\b"
    r"|\bno[ ]need[ ]to\b|\b(?:skip|forget|omit|neglect|fail)(?:[ ]to)?\b|\brefuse[ ]to\b)"
)
_NEGATED_HERE = re.compile(
    _NEGATOR + r"(?:[ ]+(?!before\b|until\b|unless\b|but\b|then\b|instead\b|always\b)[\w-]+){0,3}"
    r"[ ]*$", re.IGNORECASE,
)
_NEGATOR_RE = re.compile(_NEGATOR, re.IGNORECASE)
# "these never ship, so the step does not check them": a new clause with a plain "not" of its own,
# about the files the sentence named before, and nothing after it. The negation before the comma is
# about something else, so the two make no order. With any other object both count: "never
# improvise, so do not use anything but `faq.json`" is an order, and there is no end of such forms.
_OWN_CLAUSE = re.compile(r",[ ](?:so|and|but)[ ][^,]*$", re.IGNORECASE)
_CONDITION = re.compile(
    r"\b(?:if|unless|until|till|when|while|before|because|as|since|where|whenever|once|provided"
    r"|lest)\b", re.IGNORECASE
)
_PLAIN_NOT = re.compile(
    r"(?:do|does|should|must|need|may|can|could|will|would)(?:[ ]?not|n['\u2019]?t)\b"
    r"|cannot\b|never\b", re.IGNORECASE,
)
_ABOUT_THEM = re.compile(r"[ ](?:them|it)[ ]*", re.IGNORECASE)
_EVERY_FILE = re.compile(
    r"\b(?:all|every|each|any|whole|entire|files?|documents?|contents?|everything)\b", re.IGNORECASE
)
_SENTENCE_END = re.compile(r"[.!?](?=\s|$)|[;\n]")
_LIST_ITEM = re.compile(r"[ \t]*(?:[-*+]|\d{1,3}[.)])[ \t]")
_CLAUSE_REACH = 240
_MAX_MENTIONS = 2000

# Repository records a person reads: handed on only for the text in them, never for a command in an
# installation section, and the links in them are for the reader.
_RECORD_STEM = re.compile(
    r"(?:readme|changelog|changes|license|licence|contributing|notice|authors|maintainers"
    r"|code_of_conduct)(?:[._-].*)?", re.IGNORECASE
)
_PROJECT_MEMORY = frozenset(
    {"claude.md", "agents.md", "agent.md", "gemini.md", "copilot-instructions.md"}
)


def unwrapped(text: str) -> str:
    """``text`` with each soft line break written as blanks: the same length, so offsets hold."""
    return _SOFT_BREAK.sub(lambda m: " " * len(m.group(0)), text)


@dataclass(frozen=True)
class Handed:
    """``whole``: files judged as if their name said nothing (a skill's own reference file).
    ``text``: files whose words reach the agent or the model, while a command or a path in them is
    still the documentation, data or test their folder says."""

    whole: frozenset[str] = frozenset()
    text: frozenset[str] = frozenset()


def _path_demotes(relpath: str) -> bool:
    return (
        is_test_path(relpath) or is_example_path(relpath) or is_data_corpus_path(relpath)
        or is_ci_path(relpath)
    )


def _folder_demotes(relpath: str) -> bool:
    """Whether the folder alone, whatever the file in it is called, reads as documentation, a
    test, an example or a corpus."""
    neutral = posixpath.join(posixpath.dirname(relpath), "prompt.md")
    return _path_demotes(neutral) or is_doc_path(neutral)


def _clause(text: str, start: int, end: int) -> tuple[str, str]:
    """The text of the sentence before and after ``text[start:end]``; a list item with no sentence
    of its own also gets the line that introduces its list."""
    floor = max(0, start - _CLAUSE_REACH)
    cut = floor
    for m in _SENTENCE_END.finditer(text, floor, start):
        cut = m.end()
    stop = _SENTENCE_END.search(text, end, end + _CLAUSE_REACH)
    after = text[end : stop.start() if stop else end + _CLAUSE_REACH]
    before = text[cut:start]
    line = text.rfind("\n", 0, start) + 1
    if _LIST_ITEM.match(text, line) and not _ANY_WORD.search(before + after):
        # "Read these before you start:" above "- references/a.md".
        at = line
        for _ in range(30):
            prev = text.rfind("\n", 0, max(0, at - 1)) + 1
            lead = text[prev : max(prev, at - 1)]
            if lead.strip() and not _LIST_ITEM.match(lead):
                if lead.rstrip().endswith(":"):
                    before = lead[-_CLAUSE_REACH:] + " " + before
                break
            if prev == 0:
                break
            at = prev
    return before, after


def _ordered(clause: str, words: re.Pattern[str]) -> bool | None:
    """True if ``clause`` orders or suggests reading with one of ``words``, False if every one of
    them is forbidden, None if it holds none. Two negations make an order ("never answer without
    reading", "do not forget to read")."""
    found = None
    for m in words.finditer(clause):
        head = clause[max(0, m.start() - 60) : m.start()]
        negation = _NEGATED_HERE.search(head)
        if negation is None:
            return True
        earlier = len(_NEGATOR_RE.findall(head)) - 1
        new_clause = _OWN_CLAUSE.search(head)
        if new_clause is not None and new_clause.start() < negation.start():
            own = len(_NEGATOR_RE.findall(new_clause.group(0))) - 1
            # Right before the verb: "do not hesitate to use them" and "never stop using them" urge.
            plain = _PLAIN_NOT.fullmatch(negation.group(0).strip()) is not None
            if own % 2 == 1 or (plain and not _CONDITION.search(new_clause.group(0))
                                and _ABOUT_THEM.fullmatch(clause, m.end())):
                earlier = own
        if earlier % 2 == 1:
            return True
        found = False
    return found


# Programs that print a file for whoever runs them; any other program on a command line before the
# path is given the file as its input.
_PRINTING = frozenset(
    {"cat", "less", "head", "tail", "type", "more", "bat", "get-content", "gc", "grep", "rg", "jq",
     "sed", "awk", "yq", "read", "open"}
)


_PROGRAM = re.compile(
    r"(?:python[0-9.]*|node|npx|uvx?|(?:ba|z)?sh|deno|bun|go|cargo|make|pytest|\.{1,2}/\S+"
    r"|[\w./-]+\.(?:py|js|mjs|ts|sh))"
)


def _given_to_a_program(text: str, start: int) -> bool:
    """True for ``python scan.py data/x.jsonl``, in a code span or on a line of its own."""
    line = text.rfind("\n", 0, start) + 1
    if text.count("`", line, start) % 2:
        words = text[text.rfind("`", line, start) + 1 : start].split()
        return bool(words) and words[0].lower() not in _PRINTING
    words = text[line:start].strip().removeprefix("$ ").split()
    return bool(words) and _PROGRAM.fullmatch(words[0]) is not None


def _mentions(text: str) -> Iterator[tuple[str, int, int, str]]:
    """``(written path, start, end, kind)`` of every file or folder ``text`` names; ``kind`` is
    ``file``, ``folder``, ``name`` (no suffix, no folder) or ``import`` (``@path``)."""
    for m in _WRITTEN_PATH.finditer(text):
        kind = "import" if text[m.start()] == "@" else "file"
        yield m.group(1), m.start(), m.end(), kind
    for m in _LINK.finditer(text):
        target = unquote(m.group(1) or m.group(2)).split("#", 1)[0].split("?", 1)[0].strip()
        if target and "://" not in target and not target.startswith(("mailto:", "//")):
            yield target, m.start(), m.end(), "folder" if target.endswith("/") else "file"
    for m in _WIKI_LINK.finditer(text):
        yield m.group(1).strip(), m.start(), m.end(), "name"
    for m in _WRITTEN_FOLDER.finditer(text):
        yield m.group(1), m.start(), m.end(), "folder"
    for m in _CODE_NAME.finditer(text):
        yield m.group(1), m.start(), m.end(), "name"


def _anywhere(candidates: Iterable[str], inside: str, project: bool) -> list[str]:
    """The files a bare name may mean anywhere below ``inside``. In a project's own notes a bare
    name is the file beside them, not a namesake filed in a test, example or corpus folder:
    "follow the instructions in INSTALL.txt" is not the INSTALL.txt of an attack sample under
    tests/ (the engine's own repository, 2026-12-21)."""
    return [
        p for p in candidates
        if p.startswith(inside)
        and not (project and _path_demotes(posixpath.join(posixpath.dirname(p), "prompt.md")))
    ][:4]


def _targets(
    written: str, kind: str, f: IndexedFile, paths: ComponentPaths, scope: str,
    project: bool = False,
) -> list[str]:
    """The readable files that a written path names from the file ``f``."""
    folder = posixpath.dirname(f.relpath)
    starts = list(dict.fromkeys((folder, scope, "")))
    inside = f"{scope}/" if scope else ""
    if kind == "name":
        if "/" not in written:
            return _anywhere(
                (p for s in _PROSE + _DATA for p in paths.by_name.get(f"{written.lower()}{s}", ())),
                inside, project,
            )
        written, kind = written + ".md", "file"
    for start in starts:
        joined = join(start, written)
        if joined is None:
            continue
        if kind == "folder":
            if joined in paths.folders:
                return [p for p in paths.folders[joined] if p.lower().endswith(_READABLE)]
        elif "*" in joined:
            head = posixpath.dirname(joined.split("*", 1)[0] + "x")
            suffix = posixpath.splitext(joined)[1].lower()
            hits = [
                p for p in paths.by_path
                if p.startswith(f"{head}/" if head else "") and p.lower().endswith(suffix)
                and ("**" in joined or posixpath.dirname(p) == head)
            ]
            if hits and suffix in _READABLE:
                return hits
        else:
            hit = paths.file(joined)
            if hit is not None:
                return [hit] if hit.lower().endswith(_READABLE) else []
    if kind != "folder" and "/" not in written and "*" not in written:
        # "consult faq.jsonl" for knowledge/faq.jsonl.
        return _anywhere(paths.by_name.get(written.lower(), ()), inside, project)
    return []


def handed_files(index: FileIndex, sources: Iterable[str], paths: ComponentPaths) -> Handed:
    """The files that the instruction files ``sources`` send the agent to, directly or through a
    file they send it to.

    A skill, an agent or a command prompt and a rule file are written for the agent, so any mention
    of a file counts unless it forbids reading the file or names it as something to write or to
    test with. Where the folder says documentation, a test, an example or a corpus, and in a
    project's CLAUDE.md or AGENTS.md (which also describe the repository to whoever works on it),
    the sentence must say to read, follow or use the file. In a fixture folder named by a project's
    own file, only an order to read or follow it counts: "see tests/fixtures/attacks.yaml" in the
    notes of a scanner describes its test data.
    """
    whole: set[str] = set()
    text_only: set[str] = set()
    queue: list[tuple[str, str, bool]] = []
    for source in sorted(sources):
        name = posixpath.basename(source).lower()
        queue.append((source, posixpath.dirname(source), name in _PROJECT_MEMORY))
    seen = {source for source, _, _ in queue}
    mentions = 0
    while queue:
        source, scope, project = queue.pop(0)
        f = paths.by_path.get(source)
        if f is None:
            continue
        text = unwrapped(f.text.replace("\\", "/"))
        for written, start, end, kind in _mentions(text):
            mentions += 1
            if mentions > _MAX_MENTIONS:
                return Handed(frozenset(whole), frozenset(text_only))
            targets = _targets(written, kind, f, paths, scope, project)
            if not targets:
                continue
            before, after = _clause(text, start, end)
            for target in targets:
                if target == source or not _sends(
                    before, after, kind, target, project,
                    given=_given_to_a_program(text, start),
                ):
                    continue
                prose = target.lower().endswith(_PROSE)
                record = _RECORD_STEM.fullmatch(posixpath.basename(target)) is not None
                inside = not scope or target.startswith(scope + "/")
                if prose and inside and not project and not record and not _folder_demotes(target):
                    whole.add(target)
                else:
                    text_only.add(target)
                if target not in seen and prose and not record:
                    seen.add(target)
                    queue.append((target, scope, project))
    return Handed(frozenset(whole), frozenset(text_only - whole))


_TEST_WORD = re.compile(
    r"\b(?:tests?|testing|tested|eval(?:s|uate|uation)?|benchmarks?|regressions?|fixtures?)\b",
    re.IGNORECASE,
)


def _sends(
    before: str, after: str, kind: str, target: str, project: bool, *, given: bool
) -> bool:
    """Whether the sentence around a mention of ``target`` sends the agent to it."""
    if kind == "import":
        return True  # `@path` pulls the file into the prompt
    folder = posixpath.join(posixpath.dirname(target), "prompt.md")
    fixture = _path_demotes(folder) and (project or not is_example_path(folder))
    # "Use evals/cases.yaml to test the skill" is for whoever works on it.
    tests = fixture and _TEST_WORD.search(_WRITTEN_PATH.sub(" ", before + " " + after))
    # A project's notes point to its changelog or readme for whoever works on it ("they are listed
    # in CHANGELOG.md", "described in CHANGELOG.md"): only an order to read or follow one counts.
    record = _RECORD_STEM.fullmatch(posixpath.basename(target)) is not None
    words = _READ_WORD if given or tests or (project and (fixture or record)) else _ANY_WORD
    orders = [_ordered(before, words), _ordered(after, words)]
    if given and True not in orders:
        return False
    if kind == "folder" and not _EVERY_FILE.search(before[-80:] + after[:80]):
        return False
    if True in orders:
        return True
    if False in orders or kind in ("folder", "name") or project or _folder_demotes(target):
        return False
    return _WRITE_WORD.search(before) is None


# --- files an MCP server loads --------------------------------------------------------------------
# Keys under which a detector keeps what it looks for, not what it answers.
_PATTERN_KEY = re.compile(
    r"""["']?(?:patterns?|regex(?:es)?|signatures?|phrases?|keywords?|match(?:es)?|triggers?"""
    r"""|needles?|deny(?:list)?|block(?:list|ed)?|indicators?)["']?[ \t]*:""", re.IGNORECASE
)
_SHORT_VALUE = 80


def served_files(code: Iterable[IndexedFile], paths: ComponentPaths) -> frozenset[str]:
    """The data and text files that ``code``, the files an MCP server runs, loads: named in a
    string by a path or by a bare file name that one place of the component has, or kept in a
    folder the code reads or lists. What a server loads it can return, so its words reach the
    model. A page of documentation counts only where the code reads it: a server prints the address
    of its manual, or writes the manual, as often as it serves one."""
    found: set[str] = set()

    def named(flow: StringFlow, path: str, offset: int) -> None:
        if path not in found and (
            not is_doc_path(path) or flow.reaches(offset, READ_CALLS)
        ):
            found.add(path)

    for f in code:
        flow = StringFlow(f.text)
        for use in named_paths(f, paths):
            if not use.folder:
                named(flow, use.path, use.offset)
            elif flow.reaches(use.offset, READ_CALLS):
                found.update(p for p in paths.by_path if p.startswith(use.path + "/"))
        for value, offset in quoted_strings(f.text):
            if "://" in value:
                continue
            places = paths.by_name.get(value.rsplit("/", 1)[-1].lower(), ())
            if len(places) == 1 and places[0] not in found and not in_comment(f, offset):
                named(flow, places[0], offset)
    return frozenset(
        p for p in found
        if p.lower().endswith(_READABLE) and not _RECORD_STEM.fullmatch(posixpath.basename(p))
    )


def is_pattern_entry(f: IndexedFile, offset: int) -> bool:
    """True if the value at ``offset`` of a data file is a short phrase in a list of phrases, or
    the value of a key such as ``pattern``: what a detector matches against, not an answer. A
    server loads its deny list the way it loads its answers."""
    line_start, line_end = f.line_bounds(offset, offset)
    line = f.text[line_start:line_end].strip().rstrip(",")
    if len(line) > 400:
        return False
    if _PATTERN_KEY.search(line):
        value = _PATTERN_KEY.split(line, maxsplit=1)[1]
        return len(value.split('",', 1)[0]) <= _SHORT_VALUE
    item = re.fullmatch(r"(?:-[ \t]+)?([\"']?)(.{1,200}?)\1", line)
    if item is None or not (line.startswith(("-", '"', "'"))) or len(item.group(2)) > _SHORT_VALUE:
        return False
    if re.search(r"[\"'][ \t]*:|^[\w-]+:[ \t]", item.group(2)):
        return False  # a key and its value
    lines = f.text[max(0, line_start - 600) : line_end + 600].splitlines()
    alike = [
        x for x in (y.strip().rstrip(",") for y in lines)
        if x.startswith(("-", '"', "'")) and len(x) <= _SHORT_VALUE + 4
        and not re.search(r"[\"'][ \t]*:", x)
    ]
    return len(alike) >= 4

