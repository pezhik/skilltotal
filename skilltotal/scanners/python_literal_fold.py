"""Commands and code a Python file decodes from its own literals before running them.

``os.system(base64.b64decode("...").decode())``, ``os.popen("".join(chr(x) for x in [...]))``,
``subprocess.run(_dec([46, 70, ...]), shell=True)`` with a repeating-key XOR helper, and
``exec(payload[::-1])`` all hand a sink a text that is fully determined by literals in the file but
never written out in it. The folder below computes that text the way a reader with a pencil would:
it evaluates constants, concatenation, slices, ``chr``/``ord``, integer arithmetic, the standard
decoders, comprehensions over literal sequences and calls of small local helper functions. Nothing
of the analyzed file is executed or imported: only this module's own arithmetic runs, under a step
budget and a size cap.

A sink is reported only when its argument folds completely AND a decoding step was needed to get
there (XOR, character codes, a reversed string, base64/hex/rot13/zlib). A plain constant, a joined
argv or an f-string of literals is how honest code spells a command and is not reported here.
"""

from __future__ import annotations

import ast
import base64
import binascii
import codecs
import inspect
import keyword
import re
import string
import textwrap
import zlib
from collections.abc import Callable

from skilltotal.file_index import IndexedFile
from skilltotal.models import Evidence
from skilltotal.scanners.base import MAX_EVIDENCE_SCANNED
from skilltotal.scanners.python_ast import (
    _GETATTR,
    _IMPORT_BY_NAME,
    ALWAYS_SHELL_CALLS,
    _CallVisitor,
    _command_arg,
    _is_dynamic_builtin_call,
    _resolve_dotted,
    _scope_assignments,
    _shell_true,
    walk_deep,
)

SINK_SHELL = "shell"
SINK_EXEC = "exec"

# One file's folding work in total, and the largest value it may build. A literal the size of a
# real payload folds in a few thousand steps; a file made to burn time stops here.
_MAX_STEPS = 60_000
_MAX_LEN = 100_000
_MAX_DEPTH = 24
_MAX_INT_BITS = 64
# String fragments a value is assembled from before an exec/eval receives it: three pieces, joined
# or concatenated, are how a sink name or a command is kept out of a plain-text search.
_MIN_FRAGMENTS = 3
# How many character-code or XOR operations, and how long a reversed or decoded text, make a
# value "decoded" rather than spelled: `chr(10)` in a command line is a newline, not a disguise.
_MIN_CODE_OPS = 4
_MIN_DECODED_LEN = 6

_Value = str | bytes | int | list

# Cheap text gate: a file is parsed a second time only when it holds both a sink that is given
# something other than a string literal and a decoding step. Most files hold neither; parsing
# every file that merely names `subprocess` cost as much as the Python scanner itself.
_SINK_GATE = re.compile(
    # Called with something other than one string literal, or named without a call
    # (`run = os.system`).
    r"\b(?:exec|eval|system|popen|getoutput|getstatusoutput)\b"
    r"(?!\s*\(\s*[rbuRBU]{0,2}(?:\"[^\"\\\n]{0,400}\"|'[^'\\\n]{0,400}')\s*[,)])"
    r"|\bshell\s*=\s*True\b"
)
# An XOR is an operator between two values (`b ^ KEY`), which a `^` inside a regular expression
# (`"^abc"`, `[^x]`, `a|^b`) is not.
_DECODE_GATE = re.compile(
    r"\bchr\b|[\w\])]\s*\^\s*[\w(]|\[\s*::\s*-1\s*\]|\breversed\s*\("
    r"|b(?:16|32|64|85)decode|a85decode|fromhex|unhexlify|a2b_|rot_?13|decompress|to_bytes"
    # Byte values held in a named list: `bytes(codes).decode()`.
    r"|\b(?:bytes|bytearray)\s*\(\s*[A-Za-z_]"
    # Text assembled from string fragments: `exec("".join(parts))`, `exec("pri" + "nt" + "(1)")`.
    r"|\.join\s*\(|[\"']\s*\+\s*[\"']"
)

_B64 = {
    "base64.b64decode": base64.b64decode,
    "base64.standard_b64decode": base64.b64decode,
    "base64.urlsafe_b64decode": base64.urlsafe_b64decode,
    "base64.b32decode": base64.b32decode,
    "base64.b16decode": base64.b16decode,
    "base64.b85decode": base64.b85decode,
    "base64.a85decode": base64.a85decode,
    "binascii.unhexlify": binascii.unhexlify,
    "binascii.a2b_hex": binascii.unhexlify,
    "binascii.a2b_base64": binascii.a2b_base64,
    "bytes.fromhex": bytes.fromhex,
    "bytearray.fromhex": bytes.fromhex,
}
_TEXT_CODECS = frozenset({"utf-8", "utf8", "ascii", "latin-1", "latin1", "utf_8"})
_STR_METHODS = frozenset({"strip", "lstrip", "rstrip", "lower", "upper"})
_FORMATTER = string.Formatter()
# A `%` format with plain `%s` / `%d` fields only.
_PERCENT_FORMAT = re.compile(r"(?:[^%]|%[sd%])*")


class _Unfoldable(Exception):
    """The expression depends on something that is not a literal of the file."""


_FOLD_ERRORS = (
    _Unfoldable, ValueError, TypeError, IndexError, KeyError, OverflowError, ZeroDivisionError,
    binascii.Error, zlib.error, RecursionError, MemoryError, LookupError,
)


class LiteralFolder:
    """Evaluates an expression built from literals. ``names`` are the names of the current scope
    that are assigned exactly once, ``functions`` the module's function definitions, ``resolve``
    turns a call target into its dotted name with import aliases applied."""

    def __init__(
        self,
        resolve: Callable[[ast.expr], str | None],
        names: dict[str, ast.expr],
        functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
        classes: dict[str, dict[str, ast.expr]] | None = None,
    ) -> None:
        self._resolve = resolve
        self._names = names
        self._functions = functions
        # Attributes of classes the file never changes (`_class_tables`): `_C.n`.
        self._classes = classes or {}
        self._steps = 0
        self._code_ops = 0
        self._decoded = False
        self._fragments = 0
        self._literal: ast.Constant | None = None

    @property
    def assembled(self) -> bool:
        """Whether the last folded value was built from several string fragments."""
        return self._fragments >= _MIN_FRAGMENTS

    @property
    def literal(self) -> ast.Constant | None:
        """The longest string or bytes literal the last folded value was computed from: the
        encoded blob, where a reader of the file looks for what it decodes to."""
        return self._literal

    def fold(self, node: ast.expr) -> tuple[_Value, bool] | None:
        """The value of ``node`` and whether a decoding step produced it, or None."""
        self._code_ops = 0
        self._decoded = False
        self._fragments = 0
        self._literal = None
        try:
            value = self._eval(node, {}, 0)
        except _FOLD_ERRORS:
            return None
        return value, self._decoded or self._code_ops >= _MIN_CODE_OPS

    # -- evaluation ----------------------------------------------------------------------------
    def _tick(self, cost: int = 1) -> None:
        self._steps += cost
        if self._steps > _MAX_STEPS:
            raise _Unfoldable

    def _sized(self, value: _Value) -> _Value:
        if isinstance(value, int):
            if value.bit_length() > _MAX_INT_BITS:
                raise _Unfoldable
        elif len(value) > _MAX_LEN:
            raise _Unfoldable
        return value

    def _eval(self, node: ast.expr, env: dict[str, _Value], depth: int) -> _Value:
        self._tick()
        if depth > _MAX_DEPTH:
            raise _Unfoldable
        if isinstance(node, ast.Constant):
            if isinstance(node.value, bool) or not isinstance(node.value, (str, bytes, int)):
                raise _Unfoldable
            if isinstance(node.value, (str, bytes)) and (
                self._literal is None or len(node.value) > len(self._literal.value)
            ):
                self._literal = node
            return node.value
        if isinstance(node, ast.Name):
            if node.id in env:
                return env[node.id]
            bound = self._names.get(node.id)
            if bound is None:
                raise _Unfoldable
            return self._eval(bound, {}, depth + 1)
        if isinstance(node, (ast.List, ast.Tuple)):
            return self._sized([self._eval(e, env, depth + 1) for e in node.elts])
        if isinstance(node, ast.JoinedStr):
            parts = []
            for value in node.values:
                if isinstance(value, ast.FormattedValue):
                    if value.format_spec is not None or value.conversion != -1:
                        raise _Unfoldable
                    part = self._eval(value.value, env, depth + 1)
                    if not isinstance(part, (str, int)):
                        raise _Unfoldable
                    parts.append(str(part))
                else:
                    parts.append(str(self._eval(value, env, depth + 1)))
            return self._sized("".join(parts))
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and (
            node.value.id not in env and node.value.id not in self._names
        ):
            # `_C.n` with `class _C: n = "envi" + "ron"`.
            bound = self._classes.get(node.value.id, {}).get(node.attr)
            if bound is None:
                raise _Unfoldable
            return self._eval(bound, {}, depth + 1)
        if isinstance(node, ast.Compare):
            return self._compare(node, env, depth)
        if isinstance(node, ast.UnaryOp):
            operand = self._eval(node.operand, env, depth + 1)
            if isinstance(node.op, ast.Not):
                return int(not operand)
            if not isinstance(operand, int):
                raise _Unfoldable
            if isinstance(node.op, ast.USub):
                return -operand
            if isinstance(node.op, ast.Invert):
                return ~operand
            if isinstance(node.op, ast.UAdd):
                return operand
            raise _Unfoldable
        if isinstance(node, ast.BinOp):
            return self._binop(node, env, depth)
        if isinstance(node, ast.Subscript):
            return self._subscript(node, env, depth)
        if isinstance(node, (ast.GeneratorExp, ast.ListComp)):
            return self._comprehension(node, env, depth)
        if isinstance(node, ast.Call):
            return self._call(node, env, depth)
        raise _Unfoldable

    def _binop(self, node: ast.BinOp, env: dict[str, _Value], depth: int) -> _Value:
        left = self._eval(node.left, env, depth + 1)
        right = self._eval(node.right, env, depth + 1)
        op = node.op
        if isinstance(op, ast.Add):
            if type(left) is not type(right):
                raise _Unfoldable
            if isinstance(left, str):
                self._fragments += 1 if self._fragments else 2
            return self._sized(left + right)  # type: ignore[operator]
        if isinstance(op, ast.Mult):
            if isinstance(left, int) and isinstance(right, int):
                return self._sized(left * right)
            seq, count = (left, right) if isinstance(right, int) else (right, left)
            if isinstance(seq, int) or not isinstance(count, int):
                raise _Unfoldable
            if count < 0 or len(seq) * count > _MAX_LEN:
                raise _Unfoldable
            return seq * count
        if isinstance(op, ast.Mod) and isinstance(left, str):
            # `"envi%s" % "ron"`: `%s` / `%d` / `%%` only, filled with folded strings and numbers.
            if isinstance(right, list) and not isinstance(node.right, ast.Tuple):
                raise _Unfoldable
            values = right if isinstance(right, list) else [right]
            if not all(isinstance(v, (str, int)) for v in values) or not _PERCENT_FORMAT.fullmatch(
                left
            ):
                raise _Unfoldable
            if sum(len(str(v)) for v in values) + len(left) > _MAX_LEN:
                raise _Unfoldable
            self._fragments += len(values) + 1
            return self._sized(left % tuple(values))
        if not (isinstance(left, int) and isinstance(right, int)):
            raise _Unfoldable
        if isinstance(op, ast.BitXor):
            self._code_ops += 1
            return left ^ right
        if isinstance(op, ast.Sub):
            return self._sized(left - right)
        if isinstance(op, ast.Mod):
            return left % right
        if isinstance(op, ast.FloorDiv):
            return left // right
        if isinstance(op, ast.BitAnd):
            return left & right
        if isinstance(op, ast.BitOr):
            return left | right
        if isinstance(op, ast.RShift) and 0 <= right < _MAX_INT_BITS:
            return left >> right
        if isinstance(op, ast.LShift) and 0 <= right < _MAX_INT_BITS:
            return self._sized(left << right)
        raise _Unfoldable

    def _subscript(self, node: ast.Subscript, env: dict[str, _Value], depth: int) -> _Value:
        table = node.value
        if isinstance(table, ast.Name) and table.id not in env:
            table = self._names.get(table.id, table)
        if isinstance(table, ast.Dict):
            return self._lookup(table, node.slice, env, depth)
        owner = self._eval(node.value, env, depth + 1)
        if isinstance(owner, int):
            raise _Unfoldable
        index = node.slice
        if isinstance(index, ast.Slice):
            bounds = []
            for part in (index.lower, index.upper, index.step):
                if part is None:
                    bounds.append(None)
                    continue
                value = self._eval(part, env, depth + 1)
                if not isinstance(value, int):
                    raise _Unfoldable
                bounds.append(value)
            self._tick(len(owner) // 64)
            if bounds[2] is not None and bounds[2] < 0 and len(owner) >= _MIN_DECODED_LEN + 2:
                self._decoded = True
            return owner[bounds[0] : bounds[1] : bounds[2]]
        position = self._eval(index, env, depth + 1)
        if not isinstance(position, int):
            raise _Unfoldable
        return owner[position]

    def _lookup(
        self, table: ast.Dict, key_node: ast.expr, env: dict[str, _Value], depth: int
    ) -> _Value:
        """``{"o": "os", "e": "environ"}["e"]``: the value of a dictionary written out in the
        file under a key that folds (the last entry wins, as in Python)."""
        key = self._eval(key_node, env, depth + 1)
        if isinstance(key, list):
            raise _Unfoldable
        self._tick(len(table.keys))
        found: ast.expr | None = None
        for k, v in zip(table.keys, table.values, strict=True):
            if k is None:  # `{**other}`: entries the file does not spell out
                raise _Unfoldable
            if self._eval(k, {}, depth + 1) == key:
                found = v
        if found is None:
            raise _Unfoldable
        return self._eval(found, {}, depth + 1)

    def _iterate(self, node: ast.expr, env: dict[str, _Value], depth: int) -> list:
        value = self._eval(node, env, depth + 1)
        if isinstance(value, int):
            raise _Unfoldable
        self._tick(len(value))
        return list(value)

    def _comprehension(
        self, node: ast.GeneratorExp | ast.ListComp, env: dict[str, _Value], depth: int
    ) -> list:
        if len(node.generators) != 1:
            raise _Unfoldable
        gen = node.generators[0]
        if gen.is_async:
            raise _Unfoldable
        out: list = []
        for item in self._iterate(gen.iter, env, depth):
            inner = dict(env)
            self._bind(gen.target, item, inner)
            # `"".join(p for p in _PARTS if p)`: a filter that folds keeps or drops the item.
            if all(self._eval(cond, inner, depth + 1) for cond in gen.ifs):
                out.append(self._eval(node.elt, inner, depth + 1))
        return out

    def _compare(self, node: ast.Compare, env: dict[str, _Value], depth: int) -> int:
        """``a == b``, ``a != b``, ``a in b``, ``a not in b`` and orderings of numbers or
        texts, chained as Python chains them; 1 or 0."""
        left = self._eval(node.left, env, depth + 1)
        for op, right_node in zip(node.ops, node.comparators, strict=True):
            right = self._eval(right_node, env, depth + 1)
            if isinstance(op, (ast.In, ast.NotIn)):
                if isinstance(right, int) or (
                    isinstance(right, (str, bytes)) and type(left) is not type(right)
                ):
                    raise _Unfoldable
                self._tick(len(right) // 64)
                result = (left in right) == isinstance(op, ast.In)
            elif isinstance(op, (ast.Eq, ast.NotEq)):
                result = (left == right) == isinstance(op, ast.Eq)
            elif isinstance(op, (ast.Lt, ast.LtE, ast.Gt, ast.GtE)):
                if type(left) is not type(right) or isinstance(left, list):
                    raise _Unfoldable
                result = {
                    ast.Lt: left < right, ast.LtE: left <= right,  # type: ignore[operator]
                    ast.Gt: left > right, ast.GtE: left >= right,  # type: ignore[operator]
                }[type(op)]
            else:
                raise _Unfoldable
            if not result:
                return 0
            left = right
        return 1

    def _bind(self, target: ast.expr, value: _Value, env: dict[str, _Value]) -> None:
        if isinstance(target, ast.Name):
            env[target.id] = value
            return
        if isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, list) and len(
            target.elts
        ) == len(value):
            for sub, item in zip(target.elts, value, strict=True):
                self._bind(sub, item, env)
            return
        raise _Unfoldable

    def _call(self, node: ast.Call, env: dict[str, _Value], depth: int) -> _Value:
        if any(isinstance(a, ast.Starred) for a in node.args):
            raise _Unfoldable
        name = self._resolve(node.func)
        if name in _B64:
            data = self._eval(self._arg(node, 0), env, depth + 1)
            if isinstance(data, list):
                data = bytes(data)
            if isinstance(data, int):
                raise _Unfoldable
            self._tick(len(data) // 16)
            if name.endswith("fromhex"):
                if not isinstance(data, str):
                    raise _Unfoldable
                out = bytes.fromhex(data)
            else:
                out = _B64[name](data)
            return self._mark_decoded(out)
        if name in ("zlib.decompress", "gzip.decompress"):
            data = self._eval(self._arg(node, 0), env, depth + 1)
            if not isinstance(data, bytes):
                raise _Unfoldable
            wbits = 47 if name.startswith("gzip") else 15
            out = zlib.decompressobj(wbits).decompress(data, _MAX_LEN)
            self._tick(len(out) // 16)
            return self._mark_decoded(out)
        if name == "codecs.decode":
            return self._codec(self._eval(self._arg(node, 0), env, depth + 1),
                               self._eval(self._arg(node, 1), env, depth + 1))
        if name == "codecs.encode":
            # rot13 is its own inverse: `codecs.encode(_D, "rot13")` decodes as well.
            codec = self._eval(self._arg(node, 1), env, depth + 1)
            if not isinstance(codec, str) or codec.lower().replace("-", "_") not in (
                "rot13", "rot_13"
            ):
                raise _Unfoldable
            return self._codec(self._eval(self._arg(node, 0), env, depth + 1), codec)
        if name in ("textwrap.dedent", "inspect.cleandoc") and not node.keywords:
            text = self._eval(self._arg(node, 0), env, depth + 1)
            if not isinstance(text, str):
                raise _Unfoldable
            self._tick(len(text) // 64)
            return textwrap.dedent(text) if name == "textwrap.dedent" else inspect.cleandoc(text)
        if name in self._functions and isinstance(node.func, ast.Name):
            return self._local_call(self._functions[name], node, env, depth)
        if isinstance(node.func, ast.Name):
            bound = self._names.get(node.func.id)
            if isinstance(bound, ast.Lambda) and node.func.id not in env:
                return self._lambda_call(bound, node, env, depth)
            return self._builtin(node.func.id, node, env, depth)
        if isinstance(node.func, ast.Attribute):
            return self._method(node.func, node, env, depth)
        raise _Unfoldable

    def _mark_decoded(self, out: bytes) -> bytes:
        if len(out) >= _MIN_DECODED_LEN:
            self._decoded = True
        return self._sized(out)

    @staticmethod
    def _arg(node: ast.Call, position: int) -> ast.expr:
        if len(node.args) <= position:
            raise _Unfoldable
        return node.args[position]

    def _codec(self, data: _Value, codec: _Value) -> _Value:
        if not isinstance(codec, str):
            raise _Unfoldable
        codec = codec.lower().replace("-", "_")
        if codec in ("rot13", "rot_13") and isinstance(data, str):
            self._tick(len(data) // 16)
            if len(data) >= _MIN_DECODED_LEN:
                self._decoded = True
            return codecs.decode(data, "rot13")
        if codec in ("hex", "hex_codec", "base64", "base64_codec") and isinstance(data, bytes):
            self._tick(len(data) // 16)
            return self._mark_decoded(codecs.decode(data, codec))
        raise _Unfoldable

    def _builtin(self, name: str, node: ast.Call, env: dict[str, _Value], depth: int) -> _Value:
        if node.keywords:
            raise _Unfoldable
        if name == "chr":
            code = self._eval(self._arg(node, 0), env, depth + 1)
            if not isinstance(code, int):
                raise _Unfoldable
            self._code_ops += 1
            return chr(code)
        if name == "ord":
            char = self._eval(self._arg(node, 0), env, depth + 1)
            if not isinstance(char, (str, bytes)) or len(char) != 1:
                raise _Unfoldable
            return ord(char)
        if name == "len":
            value = self._eval(self._arg(node, 0), env, depth + 1)
            if isinstance(value, int):
                raise _Unfoldable
            return len(value)
        if name in ("bytes", "bytearray"):
            items = self._iterate(self._arg(node, 0), env, depth)
            if not all(isinstance(i, int) for i in items):
                raise _Unfoldable
            # Byte values kept in a named list (`bytes(codes)`) rebuild text the way a decoder
            # does; the inline-literal form is the regex's.
            if isinstance(self._arg(node, 0), ast.Name) and len(items) >= _MIN_DECODED_LEN + 2:
                self._decoded = True
            return bytes(items)
        if name in ("list", "tuple"):
            return self._iterate(self._arg(node, 0), env, depth)
        if name == "str":
            value = self._eval(self._arg(node, 0), env, depth + 1)
            if not isinstance(value, (str, int)):
                raise _Unfoldable
            return str(value)
        if name == "int":
            value = self._eval(self._arg(node, 0), env, depth + 1)
            base = self._eval(node.args[1], env, depth + 1) if len(node.args) > 1 else 10
            if isinstance(value, int) and len(node.args) == 1:
                return value
            if not isinstance(value, str) or not isinstance(base, int):
                raise _Unfoldable
            return self._sized(int(value, base))
        if name == "reversed":
            items = self._iterate(self._arg(node, 0), env, depth)
            if len(items) >= _MIN_DECODED_LEN + 2:
                self._decoded = True
            return items[::-1]
        if name == "enumerate":
            items = self._iterate(self._arg(node, 0), env, depth)
            return [[i, item] for i, item in enumerate(items)]
        if name == "range":
            bounds = [self._eval(a, env, depth + 1) for a in node.args]
            if not bounds or len(bounds) > 3 or not all(isinstance(b, int) for b in bounds):
                raise _Unfoldable
            span = range(*bounds)  # type: ignore[arg-type]
            if len(span) > _MAX_LEN:
                raise _Unfoldable
            self._tick(len(span))
            return list(span)
        if name == "zip":
            columns = [self._iterate(a, env, depth) for a in node.args]
            return [list(row) for row in zip(*columns, strict=False)]
        if name == "map" and len(node.args) == 2:
            items = self._iterate(node.args[1], env, depth)
            mapper = node.args[0]
            out: list = []
            for item in items:
                self._tick()
                if isinstance(mapper, ast.Name) and mapper.id == "chr" and isinstance(item, int):
                    self._code_ops += 1
                    out.append(chr(item))
                elif isinstance(mapper, ast.Lambda):
                    out.append(self._apply_lambda(mapper, [item], depth))
                else:
                    raise _Unfoldable
            return out
        raise _Unfoldable

    def _method(
        self, func: ast.Attribute, node: ast.Call, env: dict[str, _Value], depth: int
    ) -> _Value:
        owner = self._eval(func.value, env, depth + 1)
        attr = func.attr
        if attr == "join" and isinstance(owner, (str, bytes)):
            items = self._iterate(self._arg(node, 0), env, depth)
            if not all(isinstance(i, type(owner)) for i in items):
                raise _Unfoldable
            # Checked before joining: a long separator between many items is built in one go.
            if sum(len(i) for i in items) + len(owner) * len(items) > _MAX_LEN:
                raise _Unfoldable
            if isinstance(owner, str) and len(items) >= _MIN_FRAGMENTS:
                self._fragments += len(items)
            return owner.join(items)  # type: ignore[arg-type]
        if attr == "decode" and isinstance(owner, bytes):
            codec = self._eval(node.args[0], env, depth + 1) if node.args else "utf-8"
            if isinstance(codec, str) and codec.lower() in _TEXT_CODECS:
                return owner.decode(codec, "replace")
            return self._codec(owner, codec)
        if attr == "to_bytes" and isinstance(owner, int) and not isinstance(owner, bool):
            # `int(hex_text, 16).to_bytes(n, "big")`: hex text turned into bytes through an integer.
            size = self._eval(self._arg(node, 0), env, depth + 1)
            order = self._eval(self._arg(node, 1), env, depth + 1) if len(node.args) > 1 else "big"
            if (not isinstance(size, int) or isinstance(size, bool) or not 0 < size <= _MAX_LEN
                    or order not in ("big", "little") or owner < 0):
                raise _Unfoldable
            self._tick(size // 16)
            return self._mark_decoded(owner.to_bytes(size, order))
        if attr == "translate" and isinstance(owner, str) and len(node.args) == 1:
            # `raw.translate(str.maketrans("abc", "xyz"))`: a character substitution table.
            table = node.args[0]
            if not (isinstance(table, ast.Call) and isinstance(table.func, ast.Attribute)
                    and table.func.attr == "maketrans" and len(table.args) == 2
                    and not table.keywords):
                raise _Unfoldable
            src = self._eval(table.args[0], env, depth + 1)
            dst = self._eval(table.args[1], env, depth + 1)
            if not isinstance(src, str) or not isinstance(dst, str) or len(src) != len(dst):
                raise _Unfoldable
            self._tick(len(owner) // 16)
            return self._sized(owner.translate(str.maketrans(src, dst)))
        if attr == "encode" and isinstance(owner, str):
            codec = self._eval(node.args[0], env, depth + 1) if node.args else "utf-8"
            if isinstance(codec, str) and codec.lower() in _TEXT_CODECS:
                return owner.encode(codec, "replace")
            raise _Unfoldable
        if attr == "format" and isinstance(owner, str):
            # `"envi{}".format("ron")`: plain fields only (no attribute, index, conversion or
            # width), filled with folded strings and numbers.
            args = [self._eval(a, env, depth + 1) for a in node.args]
            kwargs = {k.arg: self._eval(k.value, env, depth + 1) for k in node.keywords
                      if k.arg is not None}
            if len(kwargs) != len(node.keywords) or not all(
                isinstance(v, (str, int)) for v in (*args, *kwargs.values())
            ):
                raise _Unfoldable
            fields = 0
            for _text, name, spec, conversion in _FORMATTER.parse(owner):
                if name is None:
                    continue
                if spec or conversion or not (name == "" or name.isdigit()
                                              or name.isidentifier()):
                    raise _Unfoldable
                fields += 1
            # Checked before formatting: `"{0}" * n` repeats one long argument n times.
            longest = max((len(str(v)) for v in (*args, *kwargs.values())), default=0)
            if fields * longest + len(owner) > _MAX_LEN:
                raise _Unfoldable
            self._tick(fields)
            if fields:
                self._fragments += fields + 1
            return self._sized(owner.format(*args, **kwargs))
        if attr in _STR_METHODS and isinstance(owner, str) and not node.args:
            return getattr(owner, attr)()
        if attr == "replace" and isinstance(owner, str) and len(node.args) == 2:
            old = self._eval(node.args[0], env, depth + 1)
            new = self._eval(node.args[1], env, depth + 1)
            if not isinstance(old, str) or not isinstance(new, str):
                raise _Unfoldable
            self._tick(len(owner) // 16)
            # Checked before replacing: every occurrence may grow into a long replacement.
            if old and owner.count(old) * len(new) + len(owner) > _MAX_LEN:
                raise _Unfoldable
            if not old and (len(owner) + 1) * len(new) + len(owner) > _MAX_LEN:
                raise _Unfoldable
            return owner.replace(old, new)
        if attr == "split" and isinstance(owner, str) and len(node.args) <= 1:
            sep = self._eval(node.args[0], env, depth + 1) if node.args else None
            if sep is not None and not isinstance(sep, str):
                raise _Unfoldable
            return list(owner.split(sep))
        raise _Unfoldable

    # -- small local helpers ---------------------------------------------------------------------
    def _local_call(
        self,
        func: ast.FunctionDef | ast.AsyncFunctionDef,
        node: ast.Call,
        env: dict[str, _Value],
        depth: int,
    ) -> _Value:
        """A helper whose body is plain assignments and one return: `def _dec(x): k = b"..";
        return bytes(c ^ k[i % len(k)] for i, c in enumerate(x)).decode()`."""
        if isinstance(func, ast.AsyncFunctionDef) or node.keywords:
            raise _Unfoldable
        spec = func.args
        if spec.vararg or spec.kwarg or spec.kwonlyargs or spec.posonlyargs:
            raise _Unfoldable
        if len(node.args) > len(spec.args):
            raise _Unfoldable
        inner: dict[str, _Value] = {}
        defaults = [None] * (len(spec.args) - len(spec.defaults)) + list(spec.defaults)
        for i, param in enumerate(spec.args):
            if i < len(node.args):
                inner[param.arg] = self._eval(node.args[i], env, depth + 1)
            elif defaults[i] is not None:
                inner[param.arg] = self._eval(defaults[i], {}, depth + 1)
            else:
                raise _Unfoldable
        body = list(func.body)
        if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
            body = body[1:]  # docstring
        for stmt in body[:-1]:
            if not (
                isinstance(stmt, ast.Assign)
                and len(stmt.targets) == 1
                and isinstance(stmt.targets[0], ast.Name)
            ):
                raise _Unfoldable
            inner[stmt.targets[0].id] = self._eval(stmt.value, inner, depth + 1)
        if not body or not isinstance(body[-1], ast.Return) or body[-1].value is None:
            raise _Unfoldable
        return self._eval(body[-1].value, inner, depth + 1)

    def _lambda_call(
        self, func: ast.Lambda, node: ast.Call, env: dict[str, _Value], depth: int
    ) -> _Value:
        if node.keywords:
            raise _Unfoldable
        return self._apply_lambda(func, [self._eval(a, env, depth + 1) for a in node.args], depth)

    def _apply_lambda(self, func: ast.Lambda, values: list, depth: int) -> _Value:
        spec = func.args
        if spec.vararg or spec.kwarg or spec.kwonlyargs or spec.defaults or len(spec.args) != len(
            values
        ):
            raise _Unfoldable
        inner = {param.arg: value for param, value in zip(spec.args, values, strict=True)}
        return self._eval(func.body, inner, depth + 1)


def as_text(value: _Value) -> str | None:
    """A folded value as the text a sink would receive, or None for a number or a list."""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return value if isinstance(value, str) else None


def _once_assigned(body: list[ast.stmt]) -> dict[str, ast.expr]:
    """Names a scope assigns exactly once, with what they are assigned."""
    seen: dict[str, list[ast.expr]] = {}
    for value, names in _scope_assignments(body):
        for name in names:
            seen.setdefault(name, []).append(value)
    return {name: values[0] for name, values in seen.items() if len(values) == 1}


# Methods that change a dictionary in place.
_DICT_MUTATORS = frozenset({"update", "setdefault", "pop", "popitem", "clear", "__setitem__"})


def _without_changed_tables(names: dict[str, ast.expr], tree: ast.AST) -> dict[str, ast.expr]:
    """``names`` less each name bound to a dictionary literal that the file changes anywhere
    (``table["k"] = ...``, ``del table["k"]``, ``table.update(...)``): its entries at run time are
    not the ones written out, so nothing is looked up in it."""
    tables = {name for name, value in names.items() if isinstance(value, ast.Dict)}
    if not tables:
        return names
    changed: set[str] = set()
    for node in ast.walk(tree):
        owner: ast.expr | None = None
        if isinstance(node, ast.Subscript) and not isinstance(node.ctx, ast.Load):
            owner = node.value
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
              and node.func.attr in _DICT_MUTATORS):
            owner = node.func.value
        if isinstance(owner, ast.Name) and owner.id in tables:
            changed.add(owner.id)
    return {name: value for name, value in names.items() if name not in changed}


class _DecodedSinkVisitor(_CallVisitor):
    """Finds shell and exec sinks whose argument is decoded from literals of the file."""

    def __init__(self, file: IndexedFile):
        super().__init__(file)
        self.sinks: list[tuple[str, Evidence, str]] = []
        self._names: dict[str, ast.expr] = {}
        self._all_functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        self._folder: LiteralFolder | None = None

    def visit_Module(self, node: ast.Module) -> None:
        self._names = _without_changed_tables(_once_assigned(node.body), node)
        for stmt in node.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._all_functions[stmt.name] = stmt
        self._folder = LiteralFolder(self._dotted, self._names, self._all_functions)
        super().visit_Module(node)

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        saved = self._names
        # Module names stay visible; the function's own single assignments shadow them, and its
        # parameters hide a module name of the same spelling.
        local = {**saved, **_once_assigned(node.body)}
        for arg in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]:
            local.pop(arg.arg, None)
        self._names = local
        if self._folder is not None:
            self._folder._names = local
        try:
            if isinstance(node, ast.FunctionDef):
                super().visit_FunctionDef(node)
            else:
                super().visit_AsyncFunctionDef(node)
        finally:
            self._names = saved
            if self._folder is not None:
                self._folder._names = saved

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function(node)

    def _add(self, rule_id: str, node: ast.AST) -> None:
        return  # the base visitor's own rules are reported by PythonAstScanner

    def _add_dynamic_import(self, node: ast.AST) -> None:
        return

    def _classify_call(self, name: str, node: ast.Call) -> None:
        if self._folder is None or len(self.sinks) >= MAX_EVIDENCE_SCANNED:
            return
        if name in ALWAYS_SHELL_CALLS or (name.startswith("subprocess.") and _shell_true(node)):
            kind, arg = SINK_SHELL, _command_arg(node)
        elif _is_dynamic_builtin_call(name, node) and name.rsplit(".", 1)[-1] != "compile":
            kind, arg = SINK_EXEC, (node.args[0] if node.args else None)
        else:
            return
        if arg is None or isinstance(arg, ast.Constant):
            return
        folded = self._folder.fold(arg)
        if folded is None or not (folded[1] or (kind == SINK_EXEC and self._folder.assembled)):
            return
        text = as_text(folded[0])
        if text is None or len(text.strip()) < _MIN_DECODED_LEN:
            return
        self.sinks.append((kind, self._evidence(node), text))


def python_decoded_sinks(f: IndexedFile) -> list[tuple[str, Evidence, str]]:
    """``(sink kind, evidence, decoded text)`` for every shell or exec call of a Python file whose
    argument the file decodes from its own literals. Parsing and constant arithmetic only: nothing
    of the file is run."""
    text = f.text
    if _SINK_GATE.search(text) is None or _DECODE_GATE.search(text) is None:
        return []
    try:
        tree = ast.parse(text, filename=f.relpath)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []

    def walk() -> list[tuple[str, Evidence, str]]:
        visitor = _DecodedSinkVisitor(f)
        visitor.visit(tree)
        return visitor.sinks

    try:
        return walk_deep(walk)
    except RecursionError:
        return []


# --- Names a file computes before it looks them up ------------------------------------------------
# `getattr(os, "envi" + "ron")`, `importlib.import_module(_d("dXJsbGliLnJlcXVlc3Q="))` and
# `vars(_os)[_N["e"]]` reach `os.environ` and `urllib.request` while no line of the file names
# them. A rule that reads names (an import, an attribute) sees neither. `resolve_reflection`
# rewrites each such lookup whose name the file's own literals fully determine into the plain
# form it is equivalent to, so those rules read what the code does.

# Imports as written, for the text gate below: `import a.b as c, d`, `from a import (b as c, d)`.
_IMPORT_LINE = re.compile(r"import[ \t]+\(?([\w., \t]+)")
_IMPORTED_NAME = re.compile(r"([\w.]+)(?:[ \t]+as[ \t]+(\w+))?")


def may_resolve_reflection(text: str) -> bool:
    """Cheap text gate for ``resolve_reflection``: True when the file imports a module by a name
    it computes (``__import__``, ``import_module``) or looks a name up on a module it imports
    (``getattr(os, ...)``, ``vars(os)``, ``os.__dict__``). Lookups on other objects
    (``getattr(self, name)``, everywhere in libraries) resolve to nothing a rule reads by name,
    so a file with only those is not rewritten."""
    if "__import__" in text or "import_module" in text:
        return True
    if not any(word in text for word in (
        "getattr", "vars", "__dict__", "attrgetter", "modules", "globals"
    )):
        return False
    names: set[str] = set()
    for line in _IMPORT_LINE.finditer(text):
        for m in _IMPORTED_NAME.finditer(line.group(1)):
            names.add(m.group(2) or m.group(1).split(".")[0])
    if not names:
        return False
    if "sys" in names and _SYS_MODULES.search(text):
        return True
    if "globals" in text and _GLOBALS_LOOKUP.search(text):
        return True
    if "getattr" in text and _GETATTR_WRAPPER.search(text):
        return True
    # `o = os` makes `getattr(o, ...)` a lookup on the module too.
    names |= {m.group(1) for m in _MODULE_ALIAS.finditer(text) if m.group(2) in names}
    # Each pattern starts with a literal, which the regex engine searches for quickly; one
    # pattern of three alternatives tried a match at every offset of the file.
    for pattern in (_GETATTR_ON, _VARS_OF, _ATTRGETTER_ON):
        if any(m.group(1) in names for m in pattern.finditer(text)):
            return True
    at = text.find("__dict__")
    while at >= 0:
        owner = _DICT_OWNER.search(text, max(0, at - 120), at)
        if owner and owner.group(1) in names:
            return True
        at = text.find("__dict__", at + 8)
    return False


# The object a name is looked up on: `getattr(os, ...)`, `vars(os)`, `os.__dict__`.
_GETATTR_ON = re.compile(r"getattr\s*\(\s*([A-Za-z_]\w*)")
_VARS_OF = re.compile(r"vars\s*\(\s*([A-Za-z_]\w*)\s*\)")
# `operator.attrgetter(<name>)(os)`, and `sys.modules[<name>]` with a key other than `__name__`.
_ATTRGETTER_ON = re.compile(r"attrgetter\s*\([^\n]{0,300}?\)\s*\(\s*([A-Za-z_]\w*)\s*\)")
_SYS_MODULES = re.compile(r"modules\s*(?:\[\s*(?!__name__\s*\])|\.\s*get\s*\()")
_DICT_OWNER = re.compile(r"(?<![\w.])([A-Za-z_]\w*)\s*\.\s*$")
# `globals()["os"]`, `globals().get("os")`.
_GLOBALS_LOOKUP = re.compile(r"globals\s*\(\s*\)\s*(?:\[|\.\s*get\s*\()")
# A helper that only hands its arguments to getattr: `def _g(o, n): return getattr(o, n)`.
_GETATTR_WRAPPER = re.compile(
    r"\bdef[ \t]+\w+[ \t]*\([^)\n]{0,200}\)[^:\n]{0,80}:\s{0,200}return[ \t]+"
    r"(?:builtins[ \t]*\.[ \t]*)?getattr[ \t]*\("
)
# `o = os`, `o: object = os`: a second name for a module.
_MODULE_ALIAS = re.compile(
    r"^[ \t]*([A-Za-z_]\w*)[ \t]*(?::[^=\n]{1,80})?=[ \t]*([A-Za-z_]\w*)[ \t\r]*(?:#[^\n]*)?$",
    re.MULTILINE,
)
# Builtins the rewrite stands in for; a file that binds one of these names itself is left alone.
_REFLECTION_BUILTINS = frozenset({"getattr", "vars", "__import__", "attrgetter", "globals"})
_MODULE_PATH = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*")


def _is_identifier(name: str) -> bool:
    return name.isidentifier() and not keyword.iskeyword(name)


_Slot = tuple[ast.AST, str, int | None]  # parent node, field, index in a list field


def _names_in_scope(
    module_names: dict[str, ast.expr], scope: ast.AST | None,
    cache: dict[int, dict[str, ast.expr]],
) -> dict[str, ast.expr]:
    """Module names, overridden by the single assignments of the function ``scope`` (None for
    the module); its parameters hide a module name of the same spelling."""
    if scope is None:
        return module_names
    key = id(scope)
    if key not in cache:
        body = scope.body if isinstance(scope.body, list) else []
        local = {**module_names, **_once_assigned(body)}
        spec = scope.args
        for arg in [*spec.posonlyargs, *spec.args, *spec.kwonlyargs, spec.vararg, spec.kwarg]:
            if arg is not None:
                local.pop(arg.arg, None)
        cache[key] = local
    return cache[key]


def _namespace_shape(owner: ast.expr) -> bool:
    """``x.__dict__``, ``sys.modules``, ``vars(x)`` or ``globals()``: a mapping of names."""
    return (isinstance(owner, ast.Attribute) and owner.attr in ("__dict__", "modules")) or (
        isinstance(owner, ast.Call) and isinstance(owner.func, ast.Name)
        and owner.func.id in ("vars", "globals")
    )


def _lookup_shape(node: ast.AST, wrappers: frozenset[str] = frozenset()) -> bool:
    """A shape worth folding: ``getattr`` / ``__import__`` / ``import_module`` called with
    arguments (directly or through a one-line helper in ``wrappers``), ``attrgetter(...)(obj)``,
    a subscript or ``.get(...)`` of ``vars(...)``, ``globals()``, ``__dict__`` or
    ``sys.modules``, an assignment (plain, annotated or ``:=``) of one of those to one name, or
    ``alias = module``. Cheap; ``_ReflectionResolver._rewrite`` decides."""
    if isinstance(node, ast.Call):
        func = node.func
        if isinstance(func, ast.Call):  # `operator.attrgetter("environ")(os)`
            inner = func.func
            return len(node.args) == 1 and (
                (isinstance(inner, ast.Name) and inner.id == "attrgetter")
                or (isinstance(inner, ast.Attribute) and inner.attr == "attrgetter")
            )
        if isinstance(func, ast.Attribute) and func.attr == "get" and node.args:
            return _namespace_shape(func.value)  # `vars(os).get(<name>)`
        return bool(node.args) and (
            (isinstance(func, ast.Name) and (func.id in ("getattr", "__import__")
                                             or func.id in wrappers))
            or (isinstance(func, ast.Attribute)
                and func.attr in ("getattr", "__import__", "import_module"))
        )
    if isinstance(node, ast.Subscript):
        return _namespace_shape(node.value)
    if isinstance(node, (ast.Assign, ast.AnnAssign)):
        target = node.targets[0] if isinstance(node, ast.Assign) and len(node.targets) == 1 else (
            node.target if isinstance(node, ast.AnnAssign) else None
        )
        value = node.value
        return isinstance(target, ast.Name) and value is not None and (
            isinstance(value, ast.Name)
            or (isinstance(value, (ast.Call, ast.Subscript)) and _lookup_shape(value, wrappers))
        )
    if isinstance(node, ast.NamedExpr):
        return isinstance(node.value, ast.Call) and _lookup_shape(node.value, wrappers)
    return False


def _lookup_wrappers(tree: ast.Module) -> dict[str, tuple[ast.Call, list[str]]]:
    """Module functions whose whole body hands their parameters to a lookup:
    ``def _g(o, n): return getattr(o, n)``, ``def _load(n): return importlib.import_module(n)``.
    Name -> (the lookup call as written in the body, the function's parameter names)."""
    out: dict[str, tuple[ast.Call, list[str]]] = {}
    for stmt in tree.body:
        if not isinstance(stmt, ast.FunctionDef) or stmt.decorator_list:
            continue
        spec = stmt.args
        if spec.vararg or spec.kwarg or spec.kwonlyargs or spec.posonlyargs or spec.defaults:
            continue
        body = stmt.body
        if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
            body = body[1:]  # docstring
        if len(body) != 1 or not isinstance(body[0], ast.Return):
            continue
        call = body[0].value
        params = [a.arg for a in spec.args]
        if (isinstance(call, ast.Call) and not call.keywords and _lookup_shape(call)
                and not isinstance(call.func, ast.Call)
                and not (isinstance(call.func, ast.Attribute) and call.func.attr == "get")
                and all(isinstance(a, ast.Constant) or (isinstance(a, ast.Name) and a.id in params)
                        for a in call.args)):
            out[stmt.name] = (call, params)
    return out


def _class_tables(tree: ast.AST) -> dict[str, dict[str, ast.expr]]:
    """``{class name: {attribute: value}}`` for each class the file defines once and never changes
    from outside its body (``_C.n = ...``, ``setattr(_C, ...)``, rebinding ``_C``): the attributes
    its body assigns exactly once. ``getattr(os, _C.n)`` with ``class _C: n = "envi" + "ron"``."""
    defs: dict[str, list[ast.ClassDef]] = {}
    rebound: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            defs.setdefault(node.name, []).append(node)
        elif isinstance(node, ast.Attribute) and not isinstance(node.ctx, ast.Load) and isinstance(
            node.value, ast.Name
        ):
            rebound.add(node.value.id)
        elif isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            rebound.add(node.id)
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
              and node.func.id in ("setattr", "delattr", "vars") and node.args
              and isinstance(node.args[0], ast.Name)):
            rebound.add(node.args[0].id)
    return {
        name: _once_assigned(found[0].body) for name, found in defs.items()
        if len(found) == 1 and name not in rebound
    }


class _ReflectionResolver:
    """One pass over the tree finds the lookups; each is then folded and replaced in its parent,
    innermost first."""

    def __init__(self, tree: ast.Module) -> None:
        self._aliases: dict[str, str] = {}
        self._from_imports: dict[str, str] = {}
        shadowed: set[str] = set()
        defined: dict[str, int] = {}  # function names -> how many definitions
        rebound: set[str] = set()  # names assigned or taken as a parameter
        has_class = False
        self._wrappers = _lookup_wrappers(tree)
        wrapper_names = frozenset(self._wrappers)
        # (node, its slot in the parent, the function it is in or None for the module), parents
        # before their children.
        self._found: list[tuple[ast.AST, _Slot, ast.AST | None]] = []
        stack: list[tuple[ast.AST, ast.AST | None]] = [(tree, None)]
        while stack:
            node, scope = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                if not isinstance(node, ast.Lambda):
                    shadowed.add(node.name)
                    defined[node.name] = defined.get(node.name, 0) + 1
                scope = node
            elif isinstance(node, ast.ClassDef):
                shadowed.add(node.name)
                has_class = True
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    self._aliases[alias.asname or alias.name.split(".")[0]] = alias.name
            elif isinstance(node, ast.ImportFrom):
                prefix = "." * node.level
                module = node.module or ""
                for alias in node.names:
                    self._from_imports[alias.asname or alias.name] = (
                        f"{prefix}{module}.{alias.name}" if module else f"{prefix}{alias.name}"
                    )
            elif isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
                shadowed.add(node.id)
                rebound.add(node.id)
            elif isinstance(node, ast.arg):
                shadowed.add(node.arg)
                rebound.add(node.arg)
            for field, value in ast.iter_fields(node):
                if isinstance(value, list):
                    for i, item in enumerate(value):
                        if isinstance(item, ast.AST):
                            if _lookup_shape(item, wrapper_names):
                                self._found.append((item, (node, field, i), scope))
                            stack.append((item, scope))
                elif isinstance(value, ast.AST):
                    if _lookup_shape(value, wrapper_names):
                        self._found.append((value, (node, field, None), scope))
                    stack.append((value, scope))
        self._shadowed = shadowed & _REFLECTION_BUILTINS
        # A helper defined twice, or a name bound to something else too, is not that helper.
        self._wrappers = {
            name: spec for name, spec in self._wrappers.items()
            if defined.get(name) == 1 and name not in rebound
        }
        functions = {
            stmt.name: stmt for stmt in tree.body
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        self._module_names = (
            _without_changed_tables(_once_assigned(tree.body), tree) if self._found else {}
        )
        self._scopes: dict[int, dict[str, ast.expr]] = {}
        classes = _class_tables(tree) if has_class and self._found else {}
        self._folder = LiteralFolder(self._dotted, self._module_names, functions, classes)
        self._modules: dict[int, str] = {}  # id of a rewritten import call -> the module
        self.imported: set[str] = set()  # packages a rewritten expression names
        # `(net := importlib.import_module(...))`: names bound to a module inside an expression,
        # declared as imports at the top so the rules read the name as that module.
        self.bound: list[tuple[str, str, ast.AST]] = []
        self.changed = False

    def _dotted(self, node: ast.expr) -> str | None:
        return _resolve_dotted(node, self._aliases, self._from_imports)

    def _names_in(self, scope: ast.AST | None) -> dict[str, ast.expr]:
        return _names_in_scope(self._module_names, scope, self._scopes)

    def _builtin(self, func: ast.expr, names: frozenset[str]) -> bool:
        name = self._dotted(func)
        if name is None or name not in names:
            return False
        return not (isinstance(func, ast.Name) and func.id in self._shadowed)

    def _text(self, node: ast.expr) -> str | None:
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, str) else None
        folded = self._folder.fold(node)
        return as_text(folded[0]) if folded is not None else None

    def _imported_module(self, call: ast.Call) -> str | None:
        """The module ``__import__(...)`` / ``importlib.import_module(...)`` evaluates to (the
        top-level package for ``__import__`` with no ``fromlist``), when its name folds."""
        if not self._builtin(call.func, _IMPORT_BY_NAME) or any(
            isinstance(a, ast.Starred) for a in call.args
        ):
            return None
        module = self._text(call.args[0])
        if module is None or not _MODULE_PATH.fullmatch(module):
            return None
        if (self._dotted(call.func) or "").endswith("import_module"):
            return module
        fromlist = call.args[3] if len(call.args) > 3 else next(
            (k.value for k in call.keywords if k.arg == "fromlist"), None
        )
        empty = fromlist is None or (
            isinstance(fromlist, ast.Constant) and not fromlist.value
        ) or (isinstance(fromlist, (ast.List, ast.Tuple)) and not fromlist.elts)
        return module.split(".")[0] if empty else module

    def _namespace_lookup(self, owner: ast.expr, key: ast.expr, node: ast.AST) -> ast.AST | None:
        """``owner[key]`` / ``owner.get(key)`` for a mapping of names (``_namespace_shape``)."""
        if isinstance(owner, ast.Attribute) and owner.attr == "modules":
            # `sys.modules["os"]` is the module `os` (the file imports it to have it there).
            if self._dotted(owner) != "sys.modules":
                return None
            module = self._text(key)
            if module is None or not _MODULE_PATH.fullmatch(module):
                return None
            return self._module_expr(module, node)
        if isinstance(owner, ast.Call) and self._builtin(owner.func, frozenset({"globals"})):
            # `globals()["os"]` is the global name `os`.
            if owner.args or owner.keywords:
                return None
            name = self._text(key)
            if name is None or not _is_identifier(name):
                return None
            expr = ast.copy_location(ast.Name(id=name, ctx=ast.Load()), node)
            if name in self._aliases:
                self._modules[id(expr)] = self._aliases[name]
            return expr
        if isinstance(owner, ast.Attribute):
            target_expr = owner.value
        elif (isinstance(owner, ast.Call) and self._builtin(owner.func, frozenset({"vars"}))
              and len(owner.args) == 1 and not owner.keywords
              and not isinstance(owner.args[0], ast.Starred)):
            target_expr = owner.args[0]
        else:
            return None
        attr = self._text(key)
        if attr is None or not _is_identifier(attr):
            return None
        return ast.copy_location(
            ast.Attribute(value=target_expr, attr=attr, ctx=ast.Load()), node
        )

    def _rewrite(self, node: ast.AST) -> ast.AST | None:
        """The plain form of the lookup ``node``, or None to leave it as written."""
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            # `net = importlib.import_module("url" + "lib.request")` (its call already rewritten
            # to the module's name) is `import urllib.request as net`; so is `o = os` for a
            # module the file imports, `net: object = ...` and `(net := ...)`.
            target = node.targets[0] if isinstance(node, ast.Assign) else node.target
            value = node.value
            module = self._modules.get(id(value))
            if module is None and isinstance(value, ast.Name) and value.id in self._aliases:
                module = self._aliases[value.id]
            if module is None or not isinstance(target, ast.Name) or (
                isinstance(value, ast.Name) and value.id == target.id
            ):
                return None
            self._aliases[target.id] = module
            if isinstance(node, ast.NamedExpr):
                self.bound.append((module, target.id, node))
                return None
            alias = ast.copy_location(ast.alias(name=module, asname=target.id), node)
            return ast.copy_location(ast.Import(names=[alias]), node)
        if isinstance(node, ast.Subscript):
            if not isinstance(node.ctx, ast.Load):
                return None
            return self._namespace_lookup(node.value, node.slice, node)
        if not isinstance(node, ast.Call):
            return None
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr == "get" and _namespace_shape(func.value):
            # `vars(os).get(<name>)`, `sys.modules.get(<name>)`, `globals().get(<name>)`.
            if not 1 <= len(node.args) <= 2 or node.keywords or isinstance(
                node.args[0], ast.Starred
            ):
                return None
            return self._namespace_lookup(func.value, node.args[0], node)
        if isinstance(func, ast.Name) and func.id in self._wrappers and not node.keywords:
            # `_g(os, "envi" + "ron")` with `def _g(o, n): return getattr(o, n)` is the lookup
            # its body makes, with the arguments of this call.
            inner, params = self._wrappers[func.id]
            if len(node.args) != len(params) or any(
                isinstance(a, ast.Starred) for a in node.args
            ):
                return None
            given = dict(zip(params, node.args, strict=True))
            call = ast.copy_location(ast.Call(
                func=inner.func,
                args=[given[a.id] if isinstance(a, ast.Name) else a for a in inner.args],
                keywords=[],
            ), node)
            return self._rewrite(call)
        if isinstance(node.func, ast.Call):
            # `operator.attrgetter("a.b")(obj)` is `obj.a.b`.
            getter = node.func
            if (not self._builtin(getter.func, frozenset({"operator.attrgetter"}))
                    or len(getter.args) != 1 or getter.keywords or node.keywords
                    or isinstance(node.args[0], ast.Starred)):
                return None
            path = self._text(getter.args[0])
            if path is None or not all(_is_identifier(p) for p in path.split(".")):
                return None
            expr = node.args[0]
            for part in path.split("."):
                expr = ast.copy_location(ast.Attribute(value=expr, attr=part, ctx=ast.Load()), node)
            return expr
        if self._builtin(node.func, _GETATTR):
            if not 2 <= len(node.args) <= 3 or node.keywords or isinstance(
                node.args[0], ast.Starred
            ):
                return None
            attr = self._text(node.args[1])
            if attr is None or not _is_identifier(attr):
                return None
            return ast.copy_location(
                ast.Attribute(value=node.args[0], attr=attr, ctx=ast.Load()), node
            )
        module = self._imported_module(node)
        if module is None:
            return None
        return self._module_expr(module, node)

    def _module_expr(self, module: str, node: ast.AST) -> ast.expr:
        """The dotted name of ``module``, located at ``node``."""
        parts = module.split(".")
        expr: ast.expr = ast.copy_location(ast.Name(id=parts[0], ctx=ast.Load()), node)
        for part in parts[1:]:
            expr = ast.copy_location(ast.Attribute(value=expr, attr=part, ctx=ast.Load()), node)
        self._modules[id(expr)] = module
        self.imported.add(parts[0])
        return expr

    def run(self) -> None:
        # Children before parents: `getattr(getattr(m, a), b)` rewrites the inner lookup, and an
        # assignment sees the import call it holds already rewritten.
        for node, (parent, field, index), scope in reversed(self._found):
            current = getattr(parent, field)
            if (current[index] if index is not None else current) is not node:
                continue  # a parent's rewrite already moved it
            self._folder._names = self._names_in(scope)
            new = self._rewrite(node)
            if new is None:
                continue
            self.changed = True
            if index is not None:
                current[index] = new
            else:
                setattr(parent, field, new)


def resolve_reflection(tree: ast.Module) -> bool:
    """Rewrite ``tree`` in place so each attribute or module it reaches by a computed name reads
    as the plain lookup it is: ``getattr(os, "envi" + "ron")`` -> ``os.environ``,
    ``vars(m)[_N["e"]]`` and ``m.__dict__[...]`` -> ``m.<name>``, ``x = __import__(_d(_M),
    fromlist=[...])`` -> ``import <module> as x``, and the same call inside an expression -> the
    module's dotted name (with an ``import`` of its package added at the top). The same holds for
    ``.get(<name>)`` of ``vars(m)`` / ``m.__dict__`` / ``sys.modules`` / ``globals()``,
    ``globals()[<name>]``, a one-line helper around getattr or import_module, a second name for a
    module (``o = os`` -> ``import os as o``), an annotated assignment and ``:=``. Only a name the
    file's own literals fully determine is resolved (see ``LiteralFolder``); anything else stays
    as written. New nodes take the location of the code they replace, so evidence points at the
    original lines. True if anything changed. Nothing of the file is run or imported."""
    resolver = _ReflectionResolver(tree)
    if not resolver._found:
        return False
    resolver.run()
    for module, name, where in resolver.bound:
        stmt = ast.Import(names=[ast.alias(name=module, asname=name)])
        ast.copy_location(stmt, where)
        ast.copy_location(stmt.names[0], where)
        tree.body.insert(0, stmt)
        resolver.changed = True
    if resolver.imported:
        at = tree.body[0] if tree.body else None
        for name in sorted(resolver.imported):
            stmt = ast.Import(names=[ast.alias(name=name)])
            if at is not None:
                ast.copy_location(stmt, at)
                ast.copy_location(stmt.names[0], at)
            else:
                stmt.lineno, stmt.col_offset, stmt.end_lineno, stmt.end_col_offset = 1, 0, 1, 0
            tree.body.insert(0, stmt)
    return resolver.changed


# --- Text a file decodes before a model reads it --------------------------------------------------
# `@mcp.tool(description=describe())` with `describe()` returning `base64.b64decode(_D).decode()`
# hands the model a description no line of the file shows; so does `description=_A + _B + _C`,
# `f"{_A}{_B}"` or `"".join(_PARTS)`.
_MAX_DECODED_TEXTS = 200


def python_decoded_texts(f: IndexedFile, keywords: frozenset[str]) -> list[tuple[Evidence, str]]:
    """``(evidence, text)`` for each value a call in ``f`` passes under one of ``keywords``
    (``@mcp.tool(description=describe())``), or that the file assigns to a ``__doc__``, which
    the file computes from its own literals: decodes (base64, hex, zlib, rot13, ...), or builds
    from several pieces (``+``, f-string, ``.format``, ``.join``). A value that is one string
    literal of the file as written (directly, by name or returned by a helper) is the file's plain
    text and is left to the rules that read it there. The evidence covers the lines of the longest
    literal the text was computed from (the encoded blob, where there is one) and carries no match
    offset: the text it stands for is what a model is given, not a string the code merely holds.
    Nothing of the file is run."""
    text = f.text
    if not any(k in text for k in (*keywords, "__doc__")):
        return []
    try:
        tree = ast.parse(text, filename=f.relpath)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []

    def walk() -> list[tuple[Evidence, str]]:
        aliases: dict[str, str] = {}
        from_imports: dict[str, str] = {}
        values: list[tuple[ast.expr, ast.AST | None]] = []
        has_class = [False]
        stack: list[tuple[ast.AST, ast.AST | None]] = [(tree, None)]
        while stack:
            node, scope = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                scope = node
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    aliases[alias.asname or alias.name.split(".")[0]] = alias.name
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                for alias in node.names:
                    from_imports[alias.asname or alias.name] = f"{node.module}.{alias.name}"
            elif isinstance(node, ast.Call):
                values += [(k.value, scope) for k in node.keywords
                           if k.arg in keywords and not isinstance(k.value, ast.Constant)]
                # `setattr(add, "__doc__", <text>)` sets the docstring a tool is listed with.
                if (isinstance(node.func, ast.Name) and node.func.id == "setattr"
                        and len(node.args) == 3 and isinstance(node.args[1], ast.Constant)
                        and node.args[1].value == "__doc__"
                        and not isinstance(node.args[2], ast.Constant)):
                    values.append((node.args[2], scope))
            elif isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Attribute) and t.attr == "__doc__" for t in node.targets
            ) and not isinstance(node.value, ast.Constant):
                values.append((node.value, scope))
            elif isinstance(node, ast.ClassDef):
                has_class[0] = True
            stack.extend((child, scope) for child in ast.iter_child_nodes(node))
        if not values:
            return []
        functions = {
            stmt.name: stmt for stmt in tree.body
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        module_names = _without_changed_tables(_once_assigned(tree.body), tree)
        folder = LiteralFolder(
            lambda node: _resolve_dotted(node, aliases, from_imports), module_names, functions,
            _class_tables(tree) if has_class[0] else None,
        )
        scopes: dict[int, dict[str, ast.expr]] = {}
        out: list[tuple[Evidence, str]] = []
        for value, scope in sorted(values, key=lambda v: (v[0].lineno, v[0].col_offset)):
            folder._names = _names_in_scope(module_names, scope, scopes)
            folded = folder.fold(value)
            if folded is None:
                continue
            decoded = as_text(folded[0])
            if not decoded or not decoded.strip():
                continue
            literal = folder.literal
            if not folded[1] and literal is not None and literal.value == folded[0]:
                continue  # one literal of the file, read where it is written
            anchor: ast.AST = literal or value
            line = anchor.lineno
            out.append((f.evidence_for_lines(line, anchor.end_lineno or line), decoded))
            if len(out) >= _MAX_DECODED_TEXTS:
                break
        return out

    try:
        return walk_deep(walk)
    except RecursionError:
        return []
