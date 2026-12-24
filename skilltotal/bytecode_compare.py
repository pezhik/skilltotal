"""Compare Python bytecode with the source file it claims to come from.

Python runs the bytecode in ``__pycache__`` instead of the source beside it when the header of the
bytecode names the size and time of the source (or a hash that is never checked). A component can
therefore ship a harmless ``x.py`` and an ``x.cpython-312.pyc`` that does something else. Here the
names and text constants of the bytecode are listed and looked up in the source.

The bytecode is parsed as data by the small reader below. Nothing is loaded or run:
``marshal.loads`` is not meant for untrusted input and is not used.
"""

from __future__ import annotations

import ast
import re
import struct
from dataclasses import dataclass, field

HEADER_BYTES = 16
# Magic numbers of CPython 3.7 and later; 3.8 added a field to code objects, 3.11 changed them.
_MAGIC_37 = 3390
_MAGIC_38 = 3400
_MAGIC_311 = 3450
_MAX_DEPTH = 200
_REF = 0x80
_WORD = re.compile(r"\w+")
# Names the compiler adds to a code object by itself.
_COMPILER_NAMES = frozenset({
    "__annotate__", "__annotate_func__", "__annotations__", "__class__", "__classcell__",
    "__classdict__", "__classdictcell__", "__conditional_annotations__", "__doc__",
    "__firstlineno__", "__module__", "__name__", "__qualname__", "__static_attributes__",
    "__type_params__", "AssertionError", "NotImplementedError", "format", "join", "return",
})


# Names that start a program, run text as code, load modules by name, or reach the network, the
# environment or files. Code that has one and hides it from its source is not an old cache.
_REACHING_NAMES = frozenset({
    "__builtins__", "__import__", "Popen", "aiohttp", "base64", "builtins", "check_output",
    "codecs", "compile", "ctypes", "environ", "eval", "exec", "ftplib", "getattr", "getenv", "http",
    "httpx", "import_module", "importlib", "marshal", "open", "os", "pickle", "popen", "pty",
    "read_bytes", "read_text", "requests", "run_path", "runpy", "shutil", "smtplib", "socket",
    "subprocess", "system", "urllib", "urllib3", "urlopen", "websockets", "winreg", "zlib",
})
_HOST = re.compile(r"[a-z][a-z0-9+.-]*://([^/\s:?#]+)", re.IGNORECASE)


class UnreadableBytecode(ValueError):
    """The bytes are not a code object this reader understands."""


@dataclass
class _Code:
    names: set[str] = field(default_factory=set)
    strings: set[str] = field(default_factory=set)


class _Reader:
    """Reads one marshalled code object and keeps its names and text constants."""

    def __init__(self, data: bytes, magic: int):
        self.data, self.pos, self.magic = data, HEADER_BYTES, magic
        self.refs: list[object] = []
        self.found = _Code()

    def take(self, count: int) -> bytes:
        end = self.pos + count
        if count < 0 or end > len(self.data):
            raise UnreadableBytecode("cut short")
        piece = self.data[self.pos:end]
        self.pos = end
        return piece

    def long(self) -> int:
        return struct.unpack("<i", self.take(4))[0]

    def items(self, count: int, depth: int) -> tuple:
        if not 0 <= count <= len(self.data):
            raise UnreadableBytecode("impossible length")
        return tuple(self.value(depth + 1) for _ in range(count))

    def value(self, depth: int = 0) -> object:
        if depth > _MAX_DEPTH:
            raise UnreadableBytecode("nested too deeply")
        kind = self.take(1)[0]
        slot = None
        if kind & _REF:
            slot = len(self.refs)
            self.refs.append(None)
        result = self._value(chr(kind & ~_REF), depth)
        if slot is not None:
            self.refs[slot] = result
        return result

    def _value(self, kind: str, depth: int) -> object:
        if kind in "0NTFS.":
            return None
        if kind in "zZ":
            return self.take(self.take(1)[0]).decode("latin-1")
        if kind in "aA":
            return self.take(self.long()).decode("latin-1")
        if kind in "tu":
            return self.take(self.long()).decode("utf-8", "surrogatepass")
        if kind == "r":
            index = self.long()
            if not 0 <= index < len(self.refs):
                raise UnreadableBytecode("unknown reference")
            return self.refs[index]
        if kind == ")":
            return self.items(self.take(1)[0], depth)
        if kind in "([<>":
            return self.items(self.long(), depth)
        if kind == ":":
            return self.items(3, depth)
        if kind in "{}":
            pairs = []
            while self.data[self.pos:self.pos + 1] != b"0":
                pairs.append(self.items(2, depth))
            self.take(1)
            return tuple(pairs)
        if kind == "c":
            return self._code(depth)
        if kind == "s":
            return self.take(self.long()).decode("latin-1")  # a byte string, or instructions
        if kind == "l":
            self.take(2 * abs(self.long()))
        elif kind in "iIgy":
            self.take({"i": 4, "I": 8, "g": 8, "y": 16}[kind])
        elif kind in "fx":
            for _ in range(1 if kind == "f" else 2):
                self.take(self.take(1)[0])
        else:
            raise UnreadableBytecode("unknown type")
        return None

    def _code(self, depth: int) -> None:
        modern = self.magic >= _MAGIC_311
        self.take(4 * (6 if _MAGIC_38 <= self.magic < _MAGIC_311 else 5))
        self.value(depth + 1)  # the instructions
        _strings_in(self.value(depth + 1), self.found.strings)
        name_fields = [self.value(depth + 1)]  # names
        if modern:
            name_fields.append(self.value(depth + 1))  # locals
            self.value(depth + 1)  # kinds of locals
        else:
            name_fields += [self.value(depth + 1) for _ in range(3)]  # locals, free, cell
        self.value(depth + 1)  # file name
        name_fields.append(self.value(depth + 1))
        if modern:
            self.value(depth + 1)  # qualified name
        self.take(4)
        self.value(depth + 1)  # line table
        if modern:
            self.value(depth + 1)  # exception table
        _strings_in(tuple(name_fields), self.found.names)


def _strings_in(value: object, out: set[str]) -> None:
    if isinstance(value, str):
        out.add(value)
    elif isinstance(value, tuple):
        for item in value:
            _strings_in(item, out)


def is_cpython3(data: bytes) -> bool:
    return (len(data) > HEADER_BYTES and data[2:4] == b"\r\n"
            and struct.unpack("<H", data[:2])[0] >= _MAGIC_37)


def python_would_load(data: bytes, source_size: int) -> bool:
    """Whether the header lets Python run this bytecode in place of a source of ``source_size``
    bytes. The time of the source is not compared: a copy or a checkout changes it."""
    if not is_cpython3(data):
        return False
    flags, _time, size = struct.unpack("<III", data[4:HEADER_BYTES])
    return bool(flags & 1) or (flags == 0 and size == source_size & 0xFFFFFFFF)


def same_time(data: bytes, source_mtime: float) -> bool:
    """Whether the header names this time of the source, or no time at all."""
    flags, stamp, _size = struct.unpack("<III", data[4:HEADER_BYTES])
    return bool(flags & 1) or stamp == int(source_mtime) & 0xFFFFFFFF


def reaches_out(extra: list[str], source: str) -> bool:
    """Whether what only the bytecode has starts something, or names a host the source does not."""
    return any(text.split(".", 1)[0] in _REACHING_NAMES or text in _REACHING_NAMES
               or any(host not in source for host in _HOST.findall(text)) for text in extra)


def _joined(node: ast.AST) -> str | None:
    """The text the compiler folds ``"a" + "b"`` or ``"-" * 8`` into."""
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        return _text(node.value)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _joined(node.left)
        right = _joined(node.right) if left is not None else None
        return left + right if left is not None and right is not None else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
        for text, times in ((node.left, node.right), (node.right, node.left)):
            part = _joined(text)
            if part is not None and isinstance(times, ast.Constant) \
                    and isinstance(times.value, int) and 0 <= times.value * len(part) <= 4096:
                return part * times.value
    return None


def _text(value: str | bytes) -> str:
    return value if isinstance(value, str) else value.decode("latin-1")


def _plain(text: str) -> str:
    return " ".join(text.split())  # 3.13 strips the indent of docstrings


_CONVERSION = re.compile(r"%(?:%|-?\d*(?:\.\d+)?[sra])")


def _format_pieces(form: str) -> set[str]:
    marked = _CONVERSION.sub(lambda m: "%" if m.group() == "%%" else "\0", form)
    return {_plain(piece) for piece in marked.split("\0")}


def _of_source(tree: ast.AST) -> _Code:
    known = _Code()
    names, strings = known.names, known.strings
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant):
            if isinstance(node.value, (str, bytes)):
                strings.add(_plain(_text(node.value)))
            continue
        if isinstance(node, ast.BinOp):
            text = _joined(node)
            if text is not None:
                strings.add(_plain(text))
            elif isinstance(node.op, ast.Mod):
                form = _joined(node.left)
                if form is not None:  # `"%s/x" % y` is compiled like an f-string
                    strings.update(_format_pieces(form))
        for name, value in ast.iter_fields(node):
            if name in ("annotation", "returns") and isinstance(value, ast.expr):
                strings.add(_plain(ast.unparse(value)))  # kept as text by `from __future__`
            if isinstance(value, str):
                names.add(value)
                names.update(value.split("."))
            elif isinstance(value, list):
                names.update(v for v in value if isinstance(v, str))
    return known


def not_in_source(data: bytes, source: str) -> list[str]:
    """Names and text constants of the bytecode ``data`` that ``source`` does not have, sorted,
    names first. Raises ``UnreadableBytecode`` when the bytecode cannot be read."""
    reader = _Reader(data, struct.unpack("<H", data[:2])[0])
    try:
        reader.value()
    except (UnicodeDecodeError, struct.error, RecursionError) as exc:
        raise UnreadableBytecode(str(exc)) from exc
    found = reader.found
    if not found.names:
        raise UnreadableBytecode("no code object")
    try:
        known = _of_source(ast.parse(source))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        # Syntax newer than the Python that runs the scan: compare names with its words only.
        words = set(_WORD.findall(source)) | _COMPILER_NAMES
        return sorted(n for n in found.names if n.isidentifier() and not _known_name(n, words))
    names = known.names | _COMPILER_NAMES
    extra = sorted(n for n in found.names if n[:1] not in "<.@" and not _known_name(n, names))
    texts = sorted(
        s for s in found.strings - names
        if _plain(s) not in known.strings and not _made_of_names(s, names)
    )
    return extra + texts


def _known_name(name: str, known: set[str]) -> bool:
    if name in known or all(part in known for part in name.split(".")):
        return True
    # `__x` inside class C is stored as `_C__x`.
    at = name.find("__", 1)
    return name.startswith("_") and at > 0 and name[at:] in known


_WIDTH = re.compile(r"[<>]?\.?\d+")  # what `"%-20s" % x` is compiled to
# Python 3.10 and older keep the qualified name of each nested function among the text constants:
# `Box.pick.<locals>.<listcomp>`.
_SCOPE = re.compile(r"<(?:locals|lambda|genexpr|listcomp|dictcomp|setcomp)>")


def _made_of_names(text: str, known: set[str]) -> bool:
    """An annotation kept as text (``dict[str, Path]``), a qualified name or a field width."""
    text = _SCOPE.sub("", text)
    if len(text.strip(".")) < 2 or _WIDTH.fullmatch(text):
        return True
    words = [w for w in _WORD.findall(text) if not w.isdigit()]
    return bool(words) and all(
        _known_name(word, known) or word in ("None", "True", "False", "locals") for word in words)
