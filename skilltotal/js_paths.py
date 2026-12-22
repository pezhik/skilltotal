"""What path a JavaScript expression spells out: literals, constants, templates, ``path.join``,
``new URL(x, import.meta.url)`` and the wrappers around them.

A path in the script's own folder starts with ``.``; anything else is as written (a bare package
name). An expression with a part that is known only when the program runs has no answer. Parsing
only: nothing is run.
"""

from __future__ import annotations

import base64
import binascii
import posixpath
import re

_SPACE = re.compile(r"(?:\s|/\*[^*]{0,200}\*/){0,40}")
_NAME = re.compile(r"[A-Za-z_$][\w$]{0,100}(?:\s{0,8}\??\.\s{0,8}[A-Za-z_$][\w$]{0,100}){0,6}")
_STRING = re.compile(r"\"((?:[^\"\\\n]|\\.){0,2000})\"|'((?:[^'\\\n]|\\.){0,2000})'")
_ESCAPE = re.compile(r"\\(?:x([0-9A-Fa-f]{2})|u([0-9A-Fa-f]{4})|u\{([0-9A-Fa-f]{1,6})\}|(.))",
                     re.DOTALL)
# Properties and calls that give the same path back: `url.href`, `url.toString()`.
_SAME = re.compile(
    r"\s{0,8}\.\s{0,8}(?:(?:href|pathname)(?![\w$])"
    r"|(?:toString|trim|normalize|valueOf)\s{0,8}\(\s{0,8}(?:[\"'][\w-]{1,10}[\"']\s{0,8})?\))")
_JOINS_LIST = re.compile(r"\s{0,8}\.\s{0,8}join\s{0,8}\(")
_PREFIX = re.compile(r"(?:new|await)(?![\w$.])")
_JOINS = frozenset({"join", "resolve"})
_GIVES_BACK = frozenset({"fileURLToPath", "pathToFileURL", "String", "decodeURI", "encodeURI",
                         "decodeURIComponent", "realpathSync", "normalize", "require.resolve"})
_OWN_FOLDERS = frozenset({"__dirname", "import.meta.dirname"})
_OWN_FILES = frozenset({"__filename", "import.meta.filename", "import.meta.url",
                        "module.filename"})
_MAX_DEPTH = 12
_MAX_STEPS = 400
# Steps for all the expressions of one file together.
_MAX_FILE_STEPS = 200_000
# `NAME = value` and `KEY: value`, to look a constant up in.
_ASSIGNED = re.compile(
    r"(?<![\w$.])([A-Za-z_$][\w$]{0,100})\s{0,8}(?::\s{0,8}string\s{0,8})?=(?![=>])")
_KEYED = re.compile(r"(?<![\w$.])[\"']?([A-Za-z_$][\w$]{0,100})[\"']?\s{0,8}:(?!:)")


class Constants:
    """What the names of one file hold. The file is read once for all of them."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.known: dict[str, str | None] = {}
        self.steps = 0
        self._places: dict[re.Pattern[str], dict[str, int]] = {}

    @property
    def spent(self) -> bool:
        """Whether the bound on work was reached: names past it were not looked up."""
        return self.steps > _MAX_FILE_STEPS

    def place(self, name: str) -> int | None:
        """Where the value of ``name`` is written, when it is given one exactly once."""
        pattern = _KEYED if "." in name else _ASSIGNED
        if pattern not in self._places:
            places: dict[str, int] = {}
            for m in pattern.finditer(self.text):
                places[m.group(1)] = -1 if m.group(1) in places else m.end()
            self._places[pattern] = places
        at = self._places[pattern].get(name.rsplit(".", 1)[-1], -1)
        return None if at < 0 else at


class _Reader:
    def __init__(self, text: str, own_name: str, constants: Constants) -> None:
        self.text, self.own, self.constants = text, own_name, constants
        self.steps = 0

    def skip(self, at: int) -> int:
        m = _SPACE.match(self.text, at)
        return m.end() if m else at

    def step(self) -> bool:
        self.steps += 1
        self.constants.steps += 1
        return self.steps <= _MAX_STEPS and not self.constants.spent

    def value(self, at: int, depth: int = 0) -> tuple[str | None, int]:
        """The value of the expression at ``at`` and where it ends."""
        if depth > _MAX_DEPTH or not self.step():
            return None, at
        total, at = self.term(self.skip(at), depth)
        while self.step():
            next_at = self.skip(at)
            if self.text[next_at:next_at + 1] != "+" or self.text[next_at + 1:next_at + 2] == "+":
                return total, at
            part, at = self.term(self.skip(next_at + 1), depth)
            total = None if total is None or part is None else total + part
            if total is None:
                return None, at
        return None, at

    def term(self, at: int, depth: int) -> tuple[str | None, int]:
        value, end = self._term(at, depth)
        while value is not None:
            same = _SAME.match(self.text, end)
            if same is None:
                break
            if not self.step():
                return None, end
            end = same.end()
        return value, end

    def _term(self, at: int, depth: int) -> tuple[str | None, int]:
        text = self.text
        while (word := _PREFIX.match(text, at)) is not None:
            if not self.step():
                return None, at
            at = self.skip(word.end())
        ch = text[at:at + 1]
        if ch in ("'", '"') and ch:
            m = _STRING.match(text, at)
            if m is None:
                return None, at
            return _unescaped(m.group(1) if m.group(1) is not None else m.group(2)), m.end()
        if ch == "`":
            return self.template(at + 1, depth)
        if ch == "(":
            value, end = self.value(at + 1, depth + 1)
            end = self.skip(end)
            return (value, end + 1) if text[end:end + 1] == ")" else (None, end)
        if ch == "[":
            parts, end = self.items(at + 1, "]", depth)
            joined = _JOINS_LIST.match(text, end)
            if parts is None or joined is None:
                return None, end
            seps, end = self.items(joined.end(), ")", depth)
            return (None, end) if seps is None else ((seps[0] if seps else ",").join(parts), end)
        m = _NAME.match(text, at)
        if m is None:
            return None, at
        name = re.sub(r"[\s?]+", "", m.group())
        opened = self.skip(m.end())
        if text[opened:opened + 1] == "(":
            return self.call(name, opened + 1, depth)
        if name in _OWN_FOLDERS:
            return ".", m.end()
        if name in _OWN_FILES:
            return "./" + self.own, m.end()
        for suffix in (".href", ".pathname"):
            name = name.removesuffix(suffix)
        return self.named(name, depth), m.end()

    def template(self, at: int, depth: int) -> tuple[str | None, int]:
        out: list[str] = []
        text, start = self.text, at
        while at < len(text) and at - start < 2000:
            ch = text[at]
            if ch == "`":
                return _unescaped("".join(out)), at + 1
            if ch == "\\":
                out.append(text[at:at + 2])
                at += 2
            elif text.startswith("${", at):
                value, at = self.value(at + 2, depth + 1)
                at = self.skip(at)
                if value is None or text[at:at + 1] != "}":
                    return None, at
                out.append(value)
                at += 1
            else:
                out.append(ch)
                at += 1
        return None, at

    def items(self, at: int, close: str, depth: int) -> tuple[list[str] | None, int]:
        """The comma-separated values up to ``close``; None when one is not known."""
        out: list[str] = []
        while len(out) < 32:
            at = self.skip(at)
            if self.text[at:at + 1] == close:
                return out, at + 1
            value, at = self.value(at, depth + 1)
            if value is None:
                return None, at
            out.append(value)
            at = self.skip(at)
            if self.text[at:at + 1] == ",":
                at += 1
            elif self.text[at:at + 1] != close:
                return None, at
        return None, at

    def call(self, name: str, at: int, depth: int) -> tuple[str | None, int]:
        parts, end = self.items(at, ")", depth)
        if not parts:
            return None, end
        last = name.rsplit(".", 1)[-1]
        first = parts[0]
        if last in _JOINS:
            if last == "resolve" and name.startswith("require"):
                return first, end
            if any(p.startswith("/") for p in parts[1:]) and last == "resolve":
                return None, end
            pieces = [p.strip("/") if i else p.rstrip("/") for i, p in enumerate(parts)]
            return _kept_relative("/".join(p for p in pieces if p), first), end
        if last == "URL":
            if len(parts) == 1:
                return first, end
            if ":" in first or not parts[1].startswith("."):
                return None, end
            return _kept_relative(posixpath.join(posixpath.dirname(parts[1]), first), "."), end
        if last == "dirname":
            return posixpath.dirname(first) or ".", end
        if last in _GIVES_BACK:
            return first, end
        if last == "atob" or name == "Buffer.from" and parts[1:] == ["base64"]:
            try:
                return base64.b64decode(first, validate=True).decode("ascii"), end
            except (binascii.Error, ValueError):
                return None, end
        return None, end

    def named(self, name: str, depth: int) -> str | None:
        """What a constant holds: a name given a value exactly once in the file, or a property
        (`CONFIG.pkg`) whose key is written exactly once."""
        known = self.constants.known
        if name in known:
            return known[name]
        known[name] = None  # a name defined through itself has no value
        at = self.constants.place(name)
        if at is None:
            return None
        value, end = self.value(at, depth + 1)
        after = self.text[end:end + 40].lstrip(" \t")[:1]
        # Only a whole value counts: `"./a" || other` is not "./a".
        known[name] = value if after in ("", ",", ";", ")", "}", "]", "\r", "\n", "/") else None
        return known[name]


def _kept_relative(path: str, first: str) -> str:
    """``path`` tidied, still starting with a dot when it is under the script's own folder."""
    path = posixpath.normpath(path)
    if first.startswith(".") and not path.startswith("."):
        path = "./" + path
    return path


def _unescaped(text: str) -> str:
    def plain(m: re.Match[str]) -> str:
        code = m.group(1) or m.group(2) or m.group(3)
        if code:
            return chr(min(int(code, 16), 0x10FFFF))
        return {"n": "\n", "t": "\t", "r": "\r"}.get(m.group(4), m.group(4))

    return _ESCAPE.sub(plain, text) if "\\" in text else text


def written_path(
    text: str, at: int, own_name: str = "index.js", constants: Constants | None = None
) -> tuple[str | None, int]:
    """The path the expression starting at ``at`` spells out (None when it does not), and where
    the reading stopped. ``constants`` keeps what is known of the names of the file, for a caller
    that asks more than once about it."""
    value, end = _Reader(text, own_name, constants or Constants(text)).value(at)
    if value is not None and (len(value) > 400 or "\n" in value or "\x00" in value):
        value = None
    return value, end


def path_written_at(
    text: str, start: int, end: int, own_name: str, constants: Constants | None = None
) -> str | None:
    """The path that the whole of ``text[start:end]`` spells out, or None."""
    value, stop = written_path(text, start, own_name, constants)
    return value if value is not None and not text[stop:end].strip() else None
