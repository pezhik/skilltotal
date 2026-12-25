"""JSON as the programs that start things read it: with comments, trailing commas, a byte-order
mark and literal tabs in strings.

VS Code, Cursor, dev containers, Gemini CLI and OpenCode read their configuration that way, and Bun
reads ``package.json`` so. A file that only a strict parser refuses is a working file whose command
goes unseen, so whatever looks for commands reads through here. A check that *excuses* a file
because it is plain JSON keeps the strict ``bounded_json``.
"""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Any, NamedTuple

from skilltotal import bounded_json

_STRING = r'"[^"\\]*(?:\\.[^"\\]*)*"?'
_BLOCK = r"/\*.*?(?:\*/|\Z)"
_COMMENT = re.compile(rf"{_STRING}|//[^\n\r]*|{_BLOCK}", re.DOTALL)
# JSON5, like JavaScript, also ends a line at U+2028 and U+2029.
_COMMENT_WIDE = re.compile(rf"{_STRING}|//[^\n\r\u2028\u2029]*|{_BLOCK}|[\u2028\u2029]", re.DOTALL)
_TRAILING_COMMA = re.compile(rf"{_STRING}|,(?=\s*[\]}}])", re.DOTALL)
# A template's placeholder outside a string. It may hold no quote, so no command can hide in what
# is taken out: a tag with one leaves the file unparsed.
_PLACEHOLDER = re.compile(rf'{_STRING}|\{{\{{[^{{}}"\n]{{0,200}}\}}\}}', re.DOTALL)
_BLOCK_TAG = re.compile(r"\{\{[-~]?\s*(?:[#/^!>]|(?:else|end|if|range|with)\b)")


_NOT_LINE_END = re.compile(r"[^\n\r]")


class Reading(NamedTuple):
    """One way a tolerant parser reads a file."""

    value: Any
    # Whether a part nested too deeply was read as ``null``.
    cut: bool
    # The text with its comments blanked, every offset and line as in the file: where to look for
    # a key, so that a comment beside the colon does not hide it and a key in a comment is not it.
    plain: str
    # A template whose conditional parts repeat a key: which value is used is not known.
    unsure: bool = False


def _keep_strings(m: re.Match[str]) -> str:
    return m.group() if m.group()[0] == '"' else " "


def _blank(m: re.Match[str]) -> str:
    return m.group() if m.group()[0] == '"' else _NOT_LINE_END.sub(" ", m.group())


def _fill(m: re.Match[str]) -> str:
    if m.group()[0] == '"':
        return m.group()
    return " " if _BLOCK_TAG.match(m.group()) else "null"


def blanked(text: str, *, wide_line_ends: bool = False) -> str:
    """``text`` with each comment replaced by as many spaces; line ends and strings stay."""
    return (_COMMENT_WIDE if wide_line_ends else _COMMENT).sub(_blank, text)


# A few dozen checks read the same package.json one after another.
@lru_cache(maxsize=4)
def _stripped(text: str, wide_line_ends: bool) -> tuple[str, str]:
    """``text`` with its comments blanked, and the same without its trailing commas."""
    plain = blanked(text, wide_line_ends=wide_line_ends)
    return plain, _TRAILING_COMMA.sub(_keep_strings, plain)


def _template_readings(plain: str) -> list[Reading]:
    """A template read with its placeholders filled in. When its conditional parts write a key
    twice (``"hooks": {...} {{#if a}}, "hooks": {} {{/if}}``), with the last value and with the
    first, and ``unsure`` says that neither may be the one in use."""
    text = _TRAILING_COMMA.sub(_keep_strings, _PLACEHOLDER.sub(_fill, plain))
    repeated = False

    def first_value(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        nonlocal repeated
        out: dict[str, Any] = {}
        for key, value in pairs:
            if key in out:
                repeated = True
            else:
                out[key] = value
        return out

    last, cut = bounded_json.loads_cut(text, strict=False)
    first, _cut = bounded_json.loads_cut(text, strict=False, object_pairs_hook=first_value)
    if not repeated:
        return [Reading(last, cut, plain)]
    return [Reading(last, cut, plain, True), Reading(first, cut, plain, True)]


def readings(text: str) -> list[Reading]:
    """Each way a tolerant parser can read ``text``; empty when it is not JSON. There is more than
    one only when U+2028 or U+2029 stands in a line comment (some parsers end the comment there
    and some do not, so each can hide a key from the other) and for a template that repeats a
    key."""
    body = text.removeprefix("\ufeff")
    try:
        # The stripped text only when the file is not plain JSON: large documents are common.
        value, cut = bounded_json.loads_cut(body)
        return [Reading(value, cut, text)]
    except ValueError:
        pass
    mark = text[: len(text) - len(body)]
    found: list[Reading] = []
    wide = (False, True) if "\u2028" in body or "\u2029" in body else (False,)
    for wide_line_ends in wide:
        plain, stripped = _stripped(body, wide_line_ends)
        try:
            value, cut = bounded_json.loads_cut(stripped, strict=False)
            read = [Reading(value, cut, plain)]
        except ValueError:
            try:
                read = _template_readings(plain) if "{{" in plain else []
            except ValueError:
                continue
        found += [r._replace(plain=mark + r.plain) for r in read]
    return found


def objects(text: str) -> list[dict[str, Any]]:
    """The JSON object ``text`` holds, in each of its ``readings`` (the same one twice left
    out)."""
    found: list[dict[str, Any]] = []
    for r in readings(text):
        if isinstance(r.value, dict) and r.value not in found:
            found.append(r.value)
    return found


def loads(text: str) -> Any:
    """The first of ``readings``; raises ``ValueError`` when there is none. Whatever looks for a
    command or a dependency goes through all of them instead: one reading can hide it."""
    found = readings(text)
    if not found:
        raise ValueError("not JSON, comments and trailing commas allowed")
    return found[0].value


def is_readable(text: str) -> bool:
    """Whether ``text`` can be read for certain, or holds nothing but comments."""
    found = readings(text)
    if found:
        return not any(r.unsure for r in found)
    return not blanked(text, wide_line_ends=True).strip(" \t\r\n\ufeff")
