"""A TOML 1.0 reader for ``.skilltotal.toml`` on Python 3.10, which has no ``tomllib``.

It answers as ``tomllib`` does, the same data or an error, so that a config means the same on every
Python; ``tests/test_toml_reader.py`` compares the two. The one form it refuses is an array of
tables (``[[x]]``), which no config has.

The file can come with a repository somebody else wrote, so the time is linear in its length: one
pass from start to end, where no character is looked at again because a pattern failed further on.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import date, datetime, time

_MAX_DEPTH = 100
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_BLANK = re.compile(r"[ \t]*")
# Blanks, line breaks and comments, as between the items of a list.
_GAP = re.compile(r"(?:[ \t\n]+|#[^\n]*)*")
_LINE_END = re.compile(r"[ \t]*(?:#[^\n]*)?(?:\n|\Z)")
_BARE_KEY = re.compile(r"[A-Za-z0-9_-]+")
# The three-quote forms come first. Up to two quotes before the closing three belong to the text.
_LONG = re.compile(r'"""\n?((?:[^"\\]|\\.|"(?!""))*)"""("{0,2})', re.DOTALL)
_LONG_LITERAL = re.compile(r"'''\n?((?:[^']|'(?!''))*)'''('{0,2})")
_SHORT = re.compile(r'"((?:[^"\\\n]|\\[^\n])*)"')
_SHORT_LITERAL = re.compile(r"'([^'\n]*)'")
_ESCAPE = re.compile(r"\\([ \t]*\n[ \t\n]*|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|.)", re.DOTALL)
_ESCAPED = {"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r", '"': '"', "\\": "\\"}
_TIME = r"(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?"
_DATE = re.compile(rf"\d{{4}}-\d\d-\d\d(?:[Tt ]{_TIME}(?:[Zz]|[+-](?:[01]\d|2[0-3]):[0-5]\d)?)?",
                   re.ASCII)
_CLOCK = re.compile(_TIME, re.ASCII)
_DIGITS = r"[0-9](?:_?[0-9])*"
_NUMBER = re.compile(
    r"0x[0-9A-Fa-f](?:_?[0-9A-Fa-f])*|0o[0-7](?:_?[0-7])*|0b[01](?:_?[01])*"
    rf"|[+-]?(?:0|[1-9](?:_?[0-9])*)(\.{_DIGITS})?([eE][+-]?{_DIGITS})?")
_WORD = re.compile(r"true|false|[+-]?(?:inf|nan)")


def loads(text: str) -> dict[str, object]:
    """The data of a TOML text whose line breaks are ``\\n``; ``ValueError`` when it is not TOML."""
    return _Reader(text).read()


def _unescape(match: re.Match[str]) -> str:
    code = match[1]
    if "\n" in code:  # a backslash at the end of a line joins it with the next text
        return ""
    if len(code) > 1:
        number = int(code[1:], 16)
        if number > 0x10FFFF or 0xD800 <= number <= 0xDFFF:
            raise ValueError("an escape that is no character")
        return chr(number)
    if code not in _ESCAPED:
        raise ValueError(f"unknown escape \\{code}")
    return _ESCAPED[code]


class _Reader:
    def __init__(self, text: str) -> None:
        self.text = text
        self.at = 0
        # Tables by id(); every one stays alive in the result while they are compared.
        self.inline: set[int] = set()  # complete as written
        self.closed: set[int] = set()  # have a header, or were made by a dotted key further up
        self.dotted: set[int] = set()  # made by a dotted key of the present table

    def read(self) -> dict[str, object]:
        if _CONTROL.search(self.text):
            raise ValueError("a control character")
        root: dict[str, object] = {}
        table = root
        while True:
            self._skip(_GAP)
            if self.at >= len(self.text):
                return root
            if self._take("["):
                table = self._header(root)
            else:
                self._pair(table, 0)
            if not self._skip(_LINE_END):
                raise self._error("more than one statement on the line")

    def _error(self, problem: str) -> ValueError:
        return ValueError(f"{problem} (at line {self.text.count(chr(10), 0, self.at) + 1})")

    def _skip(self, pattern: re.Pattern[str]) -> re.Match[str] | None:
        match = pattern.match(self.text, self.at)
        if match:
            self.at = match.end()
        return match

    def _take(self, char: str) -> bool:
        found = self.text.startswith(char, self.at)
        self.at += found
        return found

    def _header(self, root: dict[str, object]) -> dict[str, object]:
        if self._take("["):
            raise self._error("an array of tables")
        path = self._key()
        if not self._take("]"):
            raise self._error("a table header without its ]")
        self.closed |= self.dotted
        self.dotted = set()
        table = root
        for name in path:
            table = self._step(table, name)
        if id(table) in self.closed:
            raise self._error("a table written twice")
        self.closed.add(id(table))
        return table

    def _step(self, table: dict[str, object], name: str) -> dict[str, object]:
        inner = table.setdefault(name, {})
        if not isinstance(inner, dict) or id(inner) in self.inline:
            raise self._error("a key that has a value already")
        return inner

    def _pair(self, table: dict[str, object], depth: int) -> None:
        *path, last = self._key()
        if not self._take("="):
            raise self._error("no = after a key")
        for name in path:
            table = self._step(table, name)
            if id(table) in self.closed:
                raise self._error("a table written twice")
            self.dotted.add(id(table))
        self._skip(_BLANK)
        value = self._value(depth)
        if last in table:
            raise self._error("a key written twice")
        table[last] = value

    def _key(self) -> list[str]:
        """The parts of a key and the blanks around it."""
        parts: list[str] = []
        while True:
            self._skip(_BLANK)
            bare = self._skip(_BARE_KEY)
            parts.append(bare[0] if bare else self._string(_SHORT, _SHORT_LITERAL))
            self._skip(_BLANK)
            if not self._take("."):
                return parts

    def _string(self, basic: re.Pattern[str], literal: re.Pattern[str]) -> str:
        match = self._skip(literal)
        if match:
            return "".join(match.groups())
        match = self._skip(basic)
        if not match:
            raise self._error("not a key, a value or a complete string")
        text, *more = match.groups()
        try:
            return "".join([_ESCAPE.sub(_unescape, text), *more])
        except ValueError as exc:
            raise self._error(str(exc)) from exc

    def _value(self, depth: int) -> object:
        if depth > _MAX_DEPTH:
            raise self._error("nested too deeply")
        if self.text.startswith(('"""', "'''"), self.at):
            return self._string(_LONG, _LONG_LITERAL)
        if self.text.startswith(('"', "'"), self.at):
            return self._string(_SHORT, _SHORT_LITERAL)
        if self._take("["):
            return self._list(depth)
        if self._take("{"):
            return self._inline_table(depth)
        return self._scalar()

    def _list(self, depth: int) -> list[object]:
        items: list[object] = []
        self._skip(_GAP)
        while not self._take("]"):
            items.append(self._value(depth + 1))
            self._skip(_GAP)
            if self._take(","):
                self._skip(_GAP)
            elif not self.text.startswith("]", self.at):
                raise self._error("a list without its ]")
        return items

    def _inline_table(self, depth: int) -> dict[str, object]:
        table: dict[str, object] = {}
        self.inline.add(id(table))
        self._skip(_BLANK)
        if self._take("}"):
            return table
        while True:
            self._pair(table, depth + 1)
            self._skip(_BLANK)
            if self._take("}"):
                return table
            if not self._take(","):
                raise self._error("an inline table without its }")

    def _scalar(self) -> object:
        readers: tuple[tuple[re.Pattern[str], Callable[[re.Match[str]], object]], ...] = (
            (_DATE, _date), (_CLOCK, lambda m: time.fromisoformat(_micro(m[0]))),
            (_NUMBER, _number),
            (_WORD, lambda m: m[0] == "true" if m[0] in ("true", "false") else float(m[0])))
        for pattern, convert in readers:
            match = self._skip(pattern)
            if match:
                try:
                    return convert(match)
                except ValueError as exc:
                    raise self._error("not a number or a date") from exc
        raise self._error("not a value")


def _micro(text: str) -> str:
    """A time with six digits after the dot, the only number of them Python 3.10 always reads."""
    return re.sub(r"\.(\d+)", lambda m: "." + m[1][:6].ljust(6, "0"), text)


def _date(match: re.Match[str]) -> object:
    text = _micro(match[0]).upper().replace("Z", "+00:00")
    return datetime.fromisoformat(text) if len(text) > 10 else date.fromisoformat(text)


def _number(match: re.Match[str]) -> object:
    return float(match[0]) if match[1] or match[2] else int(match[0], 0)
