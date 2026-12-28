"""JSON as the programs that start things read it: with comments, trailing commas, a byte-order
mark and literal tabs in strings.

VS Code, Cursor, dev containers, Gemini CLI and OpenCode read their configuration that way, and Bun
reads ``package.json`` so. A file that only a strict parser refuses is a working file whose command
goes unseen, so whatever looks for commands reads through here. A check that *excuses* a file
because it is plain JSON keeps the strict ``bounded_json``.
"""

from __future__ import annotations

import json
import re
import threading
from functools import lru_cache
from itertools import islice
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


class Stated(NamedTuple):
    """A key of a manifest that says what its package is, in the first of its ``readings``."""

    value: str
    start: int | None  # where the key stands in the text, None when it is not seen there
    end: int | None  # where its value begins


# The longest name npm takes. A longer value names no release: it is not searched for.
MAX_NAME = 214
_MAX_KEPT = 1000  # and only its beginning is kept, for a note to quote
_MAX_KEYS = 200  # how many places that write a key are compared with its value
_STATED_KEYS = {key: re.compile(rf'"{key}"\s*:\s*') for key in ("name", "version")}

# What the last large texts said (None: no JSON). A manifest of several megabytes is read once for
# what it runs and once for what it names, and a crafted one takes seconds each time.
_REMEMBERED_MIN = 64 * 1024
_REMEMBERED_MAX = 8 * 1024 * 1024  # characters of all of them together: the largest manifest read
_remembered: dict[str, dict[str, Stated] | None] = {}
_remembering = threading.Lock()
_UNKNOWN: dict[str, Stated] = {}


def _stated_at(plain: str, key: str, value: str) -> tuple[int | None, int | None]:
    """Where ``plain`` writes ``key`` with ``value``, or its first ``key`` when none is seen to
    hold it. The value is compared as text: its author chose it, and a pattern made of megabytes
    of it took seconds."""
    first = None
    written = json.dumps(value, ensure_ascii=False) if len(value) <= MAX_NAME else None
    for m in islice(_STATED_KEYS[key].finditer(plain), _MAX_KEYS):
        first = first or m
        if written is None:
            break
        if plain.startswith(written, m.end()):
            return m.span()
    return first.span() if first else (None, None)


def _stated(found: list[Reading]) -> dict[str, Stated]:
    data = found[0].value if found else None
    out = {}
    for key in _STATED_KEYS:
        value = data.get(key) if isinstance(data, dict) else None
        if isinstance(value, str) and value.strip():
            kept = value if len(value) <= _MAX_KEPT else value.lstrip()[:_MAX_KEPT]
            out[key] = Stated(kept, *_stated_at(found[0].plain, key, value))
    return out


def stated(text: str) -> dict[str, Stated]:
    """The ``name`` and the ``version`` that ``text``, a ``package.json``, gives its package."""
    body = text.removeprefix("\ufeff")
    if len(body) < _REMEMBERED_MIN:
        return _stated(_readings(body, body))
    known = _remembered.get(body, _UNKNOWN)
    if known is _UNKNOWN:
        known = _stated(readings(body))
    return known or {}


def readings(text: str) -> list[Reading]:
    """Each way a tolerant parser can read ``text``; empty when it is not JSON. There is more than
    one only when U+2028 or U+2029 stands in a line comment (some parsers end the comment there
    and some do not, so each can hide a key from the other) and for a template that repeats a
    key."""
    body = text.removeprefix("\ufeff")
    if len(body) < _REMEMBERED_MIN:
        return _readings(text, body)
    known = _remembered.get(body, _UNKNOWN)
    if known is None:
        return []
    found = _readings(text, body)
    if known is not _UNKNOWN:
        return found
    said = None
    if found:
        mark = len(text) - len(body)
        said = {key: s if s.start is None else Stated(s.value, s.start - mark, s.end - mark)
                for key, s in _stated(found).items()}
    with _remembering:
        _remembered.pop(body, None)
        room = _REMEMBERED_MAX - len(body) - sum(map(len, _remembered))
        while room < 0 and _remembered:
            oldest = next(iter(_remembered))
            del _remembered[oldest]
            room += len(oldest)
        if room >= 0:
            _remembered[body] = said
    return found


def _readings(text: str, body: str) -> list[Reading]:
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
