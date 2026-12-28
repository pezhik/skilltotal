"""What a source text is in the middle of where it stops: plain code, or an open comment, string,
template or fenced block.

A file read at both ends (``skilltotal.file_parts``) continues after the part that was not
scanned. Taking the end part for plain code, or guessing from its own quotes, lets a crafted quote
turn a payload into the text of a string. So everything before the end part is read once more
cheaply, for this one answer. Where it cannot be had, the end part is scanned every way it could
be read (``possible_states``).
"""

from __future__ import annotations

import io
import re
import tokenize
from typing import NamedTuple

from skilltotal.file_index import (
    C_FAMILY_SUFFIXES,
    JS_FAMILY_SUFFIXES,
    LUA_LONG_OPEN,
    _c_code_spans,
    js_may_open_regex,
    js_opens_statement_header,
    js_regex_literal,
)

PYTHON = frozenset({".py", ".pyw", ".pyi"})
POWERSHELL = frozenset({".ps1", ".psm1", ".psd1"})
MARKDOWN = frozenset({".md", ".mdx"})


class State(NamedTuple):
    """``opener`` starts what is still open ("" for plain code). ``before`` is what else a text
    must begin with to be read the same way from here on: brackets still open and, in JavaScript,
    whether a `/` would start a regex. Python: the brackets alone, one character each."""

    opener: str = ""
    before: str = ""

    @property
    def glued(self) -> bool:
        """A line end would close it, or be taken for what the backslash escapes: nothing may
        come between it and what follows."""
        return self.opener in ("'", '"', "//", "#", "--") or self.opener.endswith("\\")

    @property
    def closer(self) -> str:
        """What ends it. A comment of one line ends with the line."""
        opener = self.opener.rstrip("\\")
        if opener[:1] in ("'", '"', "`") and opener != "```":
            return opener
        if opener in ("```", "~~~"):
            return f"\n{opener}"
        if opener.startswith("@"):
            return f"\n{opener[1]}@"
        if opener.startswith("r"):
            return opener[:0:-1]
        if opener.endswith("["):
            return "]" + "=" * opener.count("=") + "]"
        return {"/*": "*/", "<#": "#>"}.get(opener, "")


CODE = State()


def _string_end(stop: re.Pattern[str], text: str, at: int) -> int:
    """Where the string whose text starts at ``at`` stops; the length of ``text`` if it does not.
    Read escape by escape: one pattern for all of it keeps a way back for each."""
    for m in stop.finditer(text, at):
        if text[m.start()] != "\\":
            return m.start()
    return len(text)


def _ends_in_escape(text: str) -> bool:
    return (len(text) - len(text.rstrip("\\"))) % 2 == 1


# ---------------------------------------------------------------- Python

_PY_NEXT = re.compile(r'#|"""|\'\'\'|"|\'|[()\[\]{}]')
_PY_STOP = {
    '"': re.compile(r'\\[\s\S]|["\n]'),
    "'": re.compile(r"\\[\s\S]|['\n]"),
    '"""': re.compile(r'\\[\s\S]|"""'),
    "'''": re.compile(r"\\[\s\S]|'''"),
}
_F_PREFIX = re.compile(r"(?i)(?:^|[^a-z0-9_])(?:[ft]r?|r[ft])\Z")
_PAIRS = {")": "(", "]": "[", "}": "{"}


def python_tokens(text: str, at: int = 0):
    """Yield (mark, start, end) of each bracket, comment and string of ``text``. An end of -1:
    the text stops inside it. None instead of a mark: it cannot be read on."""
    while (m := _PY_NEXT.search(text, at)) is not None:
        mark = m.group()
        if mark == "#":
            at = text.find("\n", m.end())
            yield mark, m.start(), at
            if at < 0:
                return
            continue
        if mark in "()[]{}":
            at = m.end()
            yield mark, m.start(), at
            continue
        end = _string_end(_PY_STOP[mark], text, m.end())
        if not text.startswith(mark, end):
            yield mark if end == len(text) else None, m.start(), -1
            return
        # Python 3.12 lets an f-string's ``{...}`` hold the quote that opened it: a body with a
        # brace left open did not end here.
        if _F_PREFIX.search(text[max(0, m.start() - 3):m.start()]):
            body = text[m.end():end].replace("{{", "").replace("}}", "")
            if body.count("{") != body.count("}"):
                yield None, m.start(), -1
                return
        at = end + len(mark)
        yield mark, m.start(), at


def _python(text: str) -> State | None:
    brackets: list[str] = []
    for mark, start, end in python_tokens(text):
        if mark is None:
            return None
        if end < 0:
            pending = mark != "#" and _ends_in_escape(text)
            # A value and a docstring are not the same to every rule.
            value = mark != "#" and not brackets and bool(
                text[text.rfind("\n", 0, start) + 1:start].strip(" \t"))
            return State(mark + "\\" * pending, "".join(brackets) + "=" * value)
        if mark in "([{":
            brackets.append(mark)
        elif mark in ")]}" and brackets and brackets.pop() != _PAIRS[mark]:
            return None
    return State("", "".join(brackets))


def python_state_by_tokenizer(text: str) -> State | None:
    """The same, asked of Python's own tokenizer. Slower, and right about every f-string."""
    lines = io.StringIO(text)
    try:
        for _ in tokenize.generate_tokens(lines.readline):
            pass
    except tokenize.TokenError as err:
        if "string" not in str(err.args[0]):
            return None
        row, col = err.args[1]
        line = text.split("\n", row)[row - 1]
        for at in (col, col - 1):  # the column counts from 1 in some versions
            m = re.compile(r"[A-Za-z]{0,3}(\"\"\"|''')").match(line, max(0, at))
            if m:
                return State(m.group(1), "=" if line[:m.start()].strip() else "")
    except (IndentationError, SyntaxError, ValueError):
        pass
    return None


# ---------------------------------------------------------------- C-like

_C_NEXT = re.compile(r"[\"'`/]")
_JS_NEXT = re.compile(r"[\"'`/()]")
_C_STOP = {
    '"': re.compile(r'\\(?:\r\n|[\s\S])|["\n]'),
    "'": re.compile(r"\\(?:\r\n|[\s\S])|['\n]"),
    "`": re.compile(r"\\[\s\S]|`"),
}
_LINE_END = re.compile("\n")
_JS_LINE_END = re.compile("[\n\u2028\u2029]")
# More brackets than this open at once are not repeated: no program has them.
_MAX_OPEN = 10_000


def _c_like(text: str, suffix: str) -> State:
    """The same reading as ``file_index._c_code_spans``, for its last state only."""
    js = suffix in JS_FAMILY_SUFFIXES
    following = _JS_NEXT if js else _C_NEXT
    line_end = _JS_LINE_END if js else _LINE_END
    parens: list[int] = []
    closed = (-1, -1)  # the last `)` and its `(`
    dead: set[int] = set()

    def closes_header(at: int) -> bool:
        return at == closed[0] and closed[1] >= 0 and js_opens_statement_header(text, closed[1])

    def state(opener: str) -> State:
        if not js:
            return State(opener)
        before = "".join("if (" if js_opens_statement_header(text, at) else "("
                         for at in parens[-_MAX_OPEN:])
        return State(opener, before + (
            ";" if js_may_open_regex(text, len(text), closes_header) else "0"))

    at = 0
    while (m := following.search(text, at)) is not None:
        start, at, c = m.start(), m.end(), m.group()
        if c == "(":
            parens.append(start)
        elif c == ")":
            closed = (start, parens.pop() if parens else -1)
        elif c == "/":
            if text.startswith("/", at):
                end = line_end.search(text, at)
                if end is None:
                    return state("//")
                at = end.start()
            elif text.startswith("*", at):
                end = text.find("*/", at + 1)
                if end < 0:
                    return state("/*")
                at = end + 2
            elif js and js_may_open_regex(text, start, closes_header):
                at = js_regex_literal(text, start, dead) or at
        elif c == '"' and text.startswith('""', at):
            end = text.find('"""', at + 2)
            if end < 0:
                return state('"""')
            at = end + 3
        elif c == "`" and suffix == ".go":
            end = text.find("`", at)
            if end < 0:
                return state("`")
            at = end + 1
        else:
            at = _string_end(_C_STOP[c], text, at)
            if at == len(text):
                return state(c + "\\" * _ends_in_escape(text))
            at += text[at] == c
    return state("")


def _rust(text: str) -> State:
    unclosed: set[str] = set()
    comments, _strings, _regexes = _c_code_spans(text, ".rs", unclosed, stop_unclosed=True)
    for opener in unclosed:
        return State(opener + "\\" * (opener == '"' and _ends_in_escape(text)))
    in_line = comments and comments[-1][1] == len(text) and text.startswith("//", comments[-1][0])
    return State("//") if in_line else CODE


# ---------------------------------------------------------------- the rest

# Every line end ``str.splitlines`` knows: that is how the index looks for fences.
_FENCE = re.compile(
    "(?:\\A|(?<=[\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029])) {0,3}(`{3,}|~{3,})")


def _markdown(text: str) -> State:
    opened = ""
    for m in _FENCE.finditer(text):
        if not opened:
            opened = m.group(1)[0]
        elif m.group(1)[0] == opened:
            opened = ""
    return State(opened * 3)


_PS_NEXT = re.compile(r"<#|@([\"'])[ \t]*\r?\n")


def _powershell(text: str) -> State:
    """Block comments and here-strings, then the last line like any shell line."""
    at = 0
    counted, quotes = 0, [0, 0]  # the quotes of the line ``counted`` is on, up to there
    while (m := _PS_NEXT.search(text, at)) is not None:
        start, at = m.start(), m.end()
        if m.group() != "<#":
            end = re.compile(f"\n{m.group(1)}@").search(text, at - 1)
            if end is None:
                return State(f"@{m.group(1)}")
            at = end.end()
            continue
        line = text.rfind("\n", counted, start) + 1
        if line:
            counted, quotes = line, [0, 0]
        quotes = [n + text.count(q, counted, start) for n, q in zip(quotes, "\"'", strict=True)]
        counted = start
        if quotes[0] % 2 or quotes[1] % 2:
            continue
        end = text.find("#>", at)
        if end < 0:
            return State("<#")
        at = end + 2
    return _one_line(text[max(at, text.rfind("\n") + 1):])


_LUA_NEXT = re.compile(r"--(?:\[=*\[)?|\[=*\[|[\"']")


def _lua(text: str) -> State:
    at = 0
    while (m := _LUA_NEXT.search(text, at)) is not None:
        mark, at = m.group(), m.end()
        if mark.endswith("["):
            level = LUA_LONG_OPEN.search(mark).group(1)
            end = text.find(f"]{level}]", at)
            if end < 0:
                return State(mark)
            at = end + 2 + len(level)
        elif mark == "--":
            at = text.find("\n", at)
            if at < 0:
                return State("--")
        else:
            at = _string_end(_C_STOP[mark], text, at)
            if at == len(text):
                return State(mark + "\\" * _ends_in_escape(text))
            at += text[at] == mark
    return CODE


def _one_line(line: str) -> State:
    """Quotes and `#` as the rules read a shell line: no escapes, nothing carried over."""
    quote = ""
    for m in re.finditer(r"[\"'#]", line):
        c = m.group()
        if quote:
            quote = "" if c == quote else quote
        elif c != "#":
            quote = c
        elif m.start() == 0 or line[m.start() - 1] in " \t":
            return State("#")
    return State(quote)


# Quotes, brackets, slashes and backslashes are what costs time here. In the bundles measured they
# are up to a fifth of the text; a file with more of them is not worth the seconds.
_MARKS = "\"'`/()[]{}\\"
_FREE_MARKS = 100_000


def _too_dense(text: str) -> bool:
    return (len(text) > _FREE_MARKS
            and sum(map(text.count, _MARKS)) > _FREE_MARKS + len(text) // 4)


def state_at_end(text: str, suffix: str) -> State | None:
    """What ``text``, the start of a file with ``suffix``, is in the middle of; None when that
    cannot be told."""
    if _too_dense(text):
        return None
    if suffix in PYTHON:
        return _python(text)
    if suffix == ".rs":
        return _rust(text)
    if suffix in C_FAMILY_SUFFIXES:
        return _c_like(text, suffix)
    if suffix in MARKDOWN:
        return _markdown(text)
    if suffix in POWERSHELL:
        return _powershell(text)
    if suffix == ".lua":
        return _lua(text)
    return _one_line(text[text.rfind("\n") + 1:])


def possible_states(suffix: str, *, mid_line: bool) -> tuple[State, ...]:
    """What the start of an end part may be inside of, when ``state_at_end`` was not asked or
    cannot tell. The line it starts on counts only when it starts inside one."""
    openers: tuple[str, ...] = ("",)
    if suffix in PYTHON:
        openers = ("", '"""', "'''")
    elif suffix == ".rs":
        openers = ("", "/*", '"', 'r#"')
    elif suffix in JS_FAMILY_SUFFIXES:
        # Where a `/` starts a regex literal is a reading of its own.
        return (State("", ";"), State("", "0"), State("`", ";"), State("/*", ";"), *(
            State(q, ";") for q in ("'", '"') if mid_line))
    elif suffix in C_FAMILY_SUFFIXES:
        openers = ("", "`" if suffix == ".go" else '"""', "/*")
    elif suffix in MARKDOWN:
        openers = ("", "```", "~~~")
    elif suffix in POWERSHELL:
        openers = ("", "<#", '@"', "@'")
    elif suffix == ".lua":
        openers = ("", "[[")
    if mid_line and suffix not in MARKDOWN:
        openers += tuple(q for q in ("'", '"') if q not in openers)
    return tuple(State(opener) for opener in openers)
