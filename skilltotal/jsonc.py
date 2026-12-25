"""JSON as the programs that start things read it: with comments, trailing commas, a byte-order
mark and literal tabs in strings.

VS Code, Cursor, dev containers, Gemini CLI and OpenCode read their configuration that way, and Bun
reads ``package.json`` so. A file that only a strict parser refuses is a working file whose command
goes unseen, so whatever looks for commands reads through here. A check that *excuses* a file
because it is plain JSON keeps the strict ``bounded_json``.
"""

from __future__ import annotations

import re
from typing import Any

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
# For a regex over the text: what may stand on each side of a key's colon.
GAP = r"\s*(?:/\*[^*]*(?:\*(?!/)[^*]*)*\*/\s*|//[^\n\r]*[\n\r]\s*)*"
_BLOCK_TAG = re.compile(r"\{\{[-~]?\s*(?:[#/^!>]|(?:else|end|if|range|with)\b)")


def _keep_strings(m: re.Match[str]) -> str:
    return m.group() if m.group()[0] == '"' else " "


def _fill(m: re.Match[str]) -> str:
    if m.group()[0] == '"':
        return m.group()
    return " " if _BLOCK_TAG.match(m.group()) else "null"


def strip(text: str, *, wide_line_ends: bool = False) -> str:
    """``text`` without its comments and trailing commas; strings stay as they are."""
    comments = _COMMENT_WIDE if wide_line_ends else _COMMENT
    return _TRAILING_COMMA.sub(_keep_strings, comments.sub(_keep_strings, text))


def readings(text: str) -> list[tuple[Any, bool]]:
    """Each way a tolerant parser can read ``text``, as ``(value, nested too deeply to read
    whole)``; empty when it is not JSON. There are two only when U+2028 or U+2029 stands in a line
    comment: some parsers end the comment there and some do not, so each can hide a key from the
    other."""
    text = text.removeprefix("\ufeff")
    try:
        # The stripped text only when the file is not plain JSON: large documents are common.
        return [bounded_json.loads_cut(text)]
    except ValueError:
        pass
    found: list[tuple[Any, bool]] = []
    wide = (False, True) if "\u2028" in text or "\u2029" in text else (False,)
    for wide_line_ends in wide:
        plain = strip(text, wide_line_ends=wide_line_ends)
        candidates = [plain]
        if "{{" in plain:
            candidates.append(strip(_PLACEHOLDER.sub(_fill, plain)))
        for candidate in candidates:
            try:
                read = bounded_json.loads_cut(candidate, strict=False)
            except ValueError:
                continue
            if read not in found:
                found.append(read)
            break
    return found


def loads_cut(text: str) -> tuple[Any, bool]:
    """The first of ``readings``; raises ``ValueError`` when there is none."""
    found = readings(text)
    if not found:
        raise ValueError("not JSON, comments and trailing commas allowed")
    return found[0]


def loads(text: str) -> Any:
    return loads_cut(text)[0]


def is_readable(text: str) -> bool:
    """Whether ``text`` can be read, or holds nothing but comments."""
    return bool(readings(text)) or not strip(text, wide_line_ends=True).strip(" \t\r\n\ufeff")
