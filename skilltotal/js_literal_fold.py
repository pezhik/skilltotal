"""The value of a short JavaScript expression built from the file's own literals.

``process[h("656e76")]`` with ``const h = (s) => Buffer.from(s, "hex").toString()`` reads
``process.env``, and so do ``process["env"]``, ``process["e" + "nv"]``, ``process[atob("ZW52")]``
and ``process[KEY]`` with ``const KEY = "env"``. A rule that looks for ``process.env`` in the text
sees none of them. :func:`js_value` works out what such an expression evaluates to, the way a
reader with a pencil would: string literals, ``+``, names the file declares once with a value of
this kind, ``Buffer.from(x, "hex" | "base64").toString()``, ``atob(x)``,
``String.fromCharCode(<numbers>)`` and calls of a one-line helper of the file that returns one of
those decodes of its parameter. Anything else is not a value here. Nothing is executed: the only
code that runs is this module's own decoding of the literals, under a size and depth bound.
"""

from __future__ import annotations

import base64
import binascii
import re

_MAX_DEPTH = 8
_MAX_LEN = 4096

_WS = re.compile(r"\s*")
_STRING = re.compile(
    r"'((?:[^'\\\n]|\\.){0,2000})'|\"((?:[^\"\\\n]|\\.){0,2000})\"|`([^`\\$]{0,2000})`"
)
_NAME = re.compile(r"[A-Za-z_$][\w$]{0,100}")
_ENCODING = re.compile(r"""\s*,\s*['"](hex|base64|base64url)['"]\s*\)""")
_TO_STRING = re.compile(
    r"""\s*\.\s*toString\s*\(\s*(?:['"](?:utf-?8|latin1|binary|ascii)['"]\s*)?\)""", re.IGNORECASE
)
_NUMBER = re.compile(r"\s*(0x[0-9a-fA-F]{1,6}|\d{1,7})\s*")
# A helper that returns one decode of its single parameter:
# `const h = (s) => Buffer.from(s, "hex").toString();`, `function d(s) { return atob(s); }`.
_HELPER_HEAD = re.compile(
    r"(?:\b(?:const|let|var)\s+([A-Za-z_$][\w$]{0,100})\s*=\s*"
    r"(?:function\s*\(\s*([A-Za-z_$][\w$]{0,100})\s*\)\s*\{\s*return\s+"
    r"|\(?\s*([A-Za-z_$][\w$]{0,100})\s*\)?\s*=>\s*(?:\{\s*return\s+)?)"
    r"|\bfunction\s+([A-Za-z_$][\w$]{0,100})\s*\(\s*([A-Za-z_$][\w$]{0,100})\s*\)\s*\{\s*"
    r"return\s+)"
)
_DECLARATION = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]{0,100})\s*=(?![=>])\s*")
_ASSIGNMENT = re.compile(
    r"(?<![\w$.])([A-Za-z_$][\w$]{0,100})\s*(?:[-+*/%&|^]|\?\?|\|\||&&)?=(?![=>])"
)
_ESCAPE = re.compile(r"\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|.)", re.DOTALL)
_SIMPLE_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "b": "\b", "f": "\f", "v": "\v"}


class _NotAValue(Exception):
    pass


def _unescape(body: str) -> str:
    def one(m: re.Match[str]) -> str:
        e = m.group(1)
        if e[0] in "xu" and len(e) > 1:
            return chr(int(e[1:], 16))
        return _SIMPLE_ESCAPES.get(e, e)

    return _ESCAPE.sub(one, body) if "\\" in body else body


def _decode(data: str, encoding: str) -> str:
    try:
        if encoding == "hex":
            raw = bytes.fromhex(data)
        else:
            raw = base64.b64decode(data + "=" * (-len(data) % 4),
                                   altchars=b"-_" if encoding == "base64url" else None)
    except (ValueError, binascii.Error) as exc:
        raise _NotAValue from exc
    return raw.decode("utf-8", "replace")


class JsLiterals:
    """What the file's one-line decode helpers and once-declared names are, read once per file."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.helpers: dict[str, tuple[str, int]] = {}  # name -> (parameter, offset of the body)
        seen: dict[str, int] = {}
        for m in _HELPER_HEAD.finditer(text):
            name = m.group(1) or m.group(4)
            param = m.group(2) or m.group(3) or m.group(5)
            if name and param:
                seen[name] = seen.get(name, 0) + 1
                self.helpers[name] = (param, m.end())
        for name, count in seen.items():
            if count > 1:
                del self.helpers[name]
        declared: dict[str, list[int]] = {}
        for m in _DECLARATION.finditer(text):
            declared.setdefault(m.group(1), []).append(m.end())
        assigned: dict[str, int] = {}
        for m in _ASSIGNMENT.finditer(text):
            assigned[m.group(1)] = assigned.get(m.group(1), 0) + 1
        # A name declared once and never assigned again has one value.
        self.values: dict[str, int] = {
            name: ends[0] for name, ends in declared.items()
            if len(ends) == 1 and assigned.get(name, 0) <= 1
        }

    def value_at(self, pos: int, end: int | None = None) -> tuple[str, int] | None:
        """``(value, offset after the expression)`` for the expression at ``pos``, or None."""
        try:
            return _Reader(self, end if end is not None else len(self.text)).expr(pos, {}, 0)
        except (_NotAValue, RecursionError):
            return None


class _Reader:
    def __init__(self, lits: JsLiterals, end: int) -> None:
        self.lits = lits
        self.text = lits.text
        self.end = end

    def _skip(self, pos: int) -> int:
        return _WS.match(self.text, pos, self.end).end()

    def _expect(self, pos: int, char: str) -> int:
        pos = self._skip(pos)
        if not self.text.startswith(char, pos) or pos >= self.end:
            raise _NotAValue
        return pos + 1

    def expr(self, pos: int, env: dict[str, str], depth: int) -> tuple[str, int]:
        if depth > _MAX_DEPTH:
            raise _NotAValue
        value, pos = self.term(pos, env, depth)
        while True:
            nxt = self._skip(pos)
            if nxt < self.end and self.text[nxt] == "+" and self.text[nxt + 1 : nxt + 2] != "=":
                more, pos = self.term(nxt + 1, env, depth)
                value += more
                if len(value) > _MAX_LEN:
                    raise _NotAValue
            else:
                return value, pos

    def term(self, pos: int, env: dict[str, str], depth: int) -> tuple[str, int]:
        pos = self._skip(pos)
        text = self.text
        if pos >= self.end:
            raise _NotAValue
        m = _STRING.match(text, pos, self.end)
        if m:
            body = m.group(1) if m.group(1) is not None else (
                m.group(2) if m.group(2) is not None else m.group(3))
            return _unescape(body), m.end()
        if text[pos] == "(":
            value, pos = self.expr(pos + 1, env, depth + 1)
            return value, self._expect(pos, ")")
        m = _NAME.match(text, pos, self.end)
        if not m:
            raise _NotAValue
        name, after = m.group(0), m.end()
        if name == "Buffer" and re.match(r"\s*\.\s*from\s*\(", text[after : after + 40]):
            open_at = text.index("(", after)
            data, pos = self.expr(open_at + 1, env, depth + 1)
            enc = _ENCODING.match(text, pos, self.end)
            if not enc:
                raise _NotAValue
            out = _TO_STRING.match(text, enc.end(), self.end)
            if not out:
                raise _NotAValue
            return _decode(data, enc.group(1)), out.end()
        if name == "String" and re.match(r"\s*\.\s*fromCharCode\s*\(", text[after : after + 40]):
            pos = text.index("(", after) + 1
            chars = []
            while True:
                n = _NUMBER.match(text, pos, self.end)
                if not n:
                    raise _NotAValue
                chars.append(chr(int(n.group(1), 0) % 0x110000))
                pos = n.end()
                if text.startswith(")", pos):
                    return "".join(chars), pos + 1
                if not text.startswith(",", pos) or len(chars) > _MAX_LEN:
                    raise _NotAValue
                pos += 1
        call = self._skip(after)
        if call < self.end and text[call] == "(":
            if name == "atob":
                data, pos = self.expr(call + 1, env, depth + 1)
                return _decode(data, "base64"), self._expect(pos, ")")
            helper = self.lits.helpers.get(name)
            if helper is None:
                raise _NotAValue
            arg, pos = self.expr(call + 1, env, depth + 1)
            pos = self._expect(pos, ")")
            param, body = helper
            inner = _Reader(self.lits, len(text))
            value, _ = inner.expr(body, {param: arg}, depth + 1)
            return value, pos
        if name in env:
            return env[name], after
        start = self.lits.values.get(name)
        if start is None:
            raise _NotAValue
        value, _ = _Reader(self.lits, len(text)).expr(start, {}, depth + 1)
        return value, after


def js_value(text: str, pos: int, end: int | None = None,
             literals: JsLiterals | None = None) -> tuple[str, int] | None:
    """``(value, offset after the expression)`` of the expression that starts at ``pos`` in the
    JavaScript ``text`` (read no further than ``end``), or None when it is not built from the
    file's literals alone."""
    return (literals or JsLiterals(text)).value_at(pos, end)
