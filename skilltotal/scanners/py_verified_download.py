"""Whether a Python file checks a download against a pinned hash before it starts it.

The word ``sha256`` in a file says nothing: it may stand in a comment, hash another file, or be
compared without a consequence. :func:`runs_only_verified` answers for one download target by
reading the syntax tree. Every call that starts the target must come after a check that

* hashes the whole content of that same file (or the bytes that are then written to it),
* compares the digest with a value written in the component (not one the network returned), and
* does not go on to the start when they differ,

and between reading the content and starting the file nothing may run that could replace it: only
calls known to be harmless there. The check may sit in a function of the same file
(``verify(path, SHA)``, ``if not matches(path): ...``, ``path = fetch(URL, SHA)``). Whatever this
module cannot follow counts as not verified. Parsing only: nothing is run or imported.
"""

from __future__ import annotations

import ast
import sys
from collections.abc import Iterator
from dataclasses import dataclass, replace

from skilltotal.scanners.py_download_run import DownloadRun

_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
_SCOPES = (*_FUNCTIONS, ast.Module)
_LOOPS = (ast.For, ast.AsyncFor, ast.While)
_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
_MAX_DEPTH = 12
# Downloads of one file, and starts of one download, that are looked at; past that a file is
# generated text and its downloads count as not verified.
_MAX_ASKED = 20
# An installer is far shorter; reading the tree of a huge file for one would take seconds.
_MAX_TEXT = 200_000

_HASHES = frozenset({
    "sha256", "sha384", "sha512", "sha512_256", "sha3_256", "sha3_384", "sha3_512",
})
_PROCESS_CALLS = frozenset({
    "Popen", "run", "call", "check_call", "check_output", "getoutput", "getstatusoutput", "system",
    "popen", "startfile", "create_subprocess_exec", "create_subprocess_shell", "posix_spawn",
    "posix_spawnp",
})
# Arguments that change which file the same path starts, or run code of their own.
_CHANGES_THE_FILE = frozenset({"cwd", "executable", "preexec_fn", None})
_COMPARE = frozenset({"hmac.compare_digest", "secrets.compare_digest"})
_EXITS = frozenset({"sys.exit", "os._exit", "os.abort", "builtins.exit", "builtins.quit"})
_WRAPPERS = frozenset({"builtins.str", "pathlib.Path", "os.fspath", "os.path.abspath"})
_SAME_PATH = frozenset({"resolve", "absolute", "as_posix"})
_SAME_TEXT = frozenset({"lower", "upper", "casefold", "strip"})
# What may run between the hash and the start: none of these writes to a file or fetches.
_HARMLESS = _COMPARE | _EXITS | _WRAPPERS | frozenset({
    "builtins.print", "builtins.int", "builtins.len", "builtins.iter", "builtins.bool",
    "builtins.repr", "os.chmod", "os.stat", "os.access", "os.path.exists", "os.path.isfile",
    "os.path.getsize", "os.path.join", "os.path.basename", "os.path.dirname", "functools.partial",
    "sys.stderr.write", "sys.stdout.write", "sys.stdout.flush", "sys.stderr.flush",
    "platform.system", "platform.machine", "logging.info", "logging.debug", "logging.warning",
    "logging.error", "logging.getLogger", "os.remove", "os.unlink", "os.path.expanduser",
    "os.environ.get", "os.getenv", "tempfile.gettempdir",
})
_HARMLESS_METHODS = _SAME_PATH | _SAME_TEXT | frozenset({
    "read", "read_bytes", "update", "hexdigest", "digest", "chmod", "stat", "exists", "is_file",
    "format", "join", "get", "info", "error", "warning", "debug", "close", "startswith", "unlink",
})
# Programs that only mark a file as one that may be started.
_MARKERS = frozenset({"chmod", "xattr"})
# Methods that change a table of pinned hashes.
_MUTATES = frozenset({
    "update", "setdefault", "append", "extend", "insert", "pop", "popitem", "clear",
})
# With one of these a name need not mean what the file's text says it does.
_REWIRES = frozenset({
    "exec", "eval", "compile", "setattr", "delattr", "globals", "locals", "vars", "__import__",
    "import_module", "reload",
})
# A file of the component under one of these names would be imported in place of the real module.
TRUSTED_MODULES = frozenset({"hashlib", "hmac", "secrets", "pathlib", "os", "functools", "logging"})

Pos = tuple[int, int]
# A variable: the scope that binds it and its name; or ("lit", text) for a path written out.
Key = tuple[object, str]


@dataclass(frozen=True)
class _Binding:
    kind: str  # value, element, with, param, def, import, other
    node: ast.AST | None = None
    name: str = ""  # an import's dotted name


@dataclass(frozen=True)
class _Checked:
    """Content that was hashed: a file at a path, or the bytes a name holds."""

    kind: str  # path, bytes
    key: Key
    at: Pos  # from here on nothing may replace the content


def _start(node: ast.AST) -> Pos:
    return node.lineno, node.col_offset  # type: ignore[attr-defined]


def _end(node: ast.AST) -> Pos:
    return node.end_lineno, node.end_col_offset  # type: ignore[attr-defined]


def _literal_path(text: str) -> Key:
    return "lit", text.replace("\\", "/").removeprefix("./")


def _root(node: ast.AST) -> ast.AST:
    while isinstance(node, (ast.Attribute, ast.Subscript)):
        node = node.value
    return node


class _Reader:
    def __init__(self, tree: ast.Module) -> None:
        self.tree = tree
        self.parent: dict[ast.AST, ast.AST] = {}
        self.bound: dict[Key, list[_Binding]] = {}
        self.calls: list[ast.Call] = []
        self.loads: dict[Key, int] = {}
        self.defined: set[str] = set()
        self.rewired = False
        self._loops: list[ast.AST] = []
        self._generators: set[ast.AST] = set()
        self._calls_of: dict[Key, list[ast.Call]] = {}
        self._updates: dict[Key, list[ast.Call]] = {}
        self._mutated: set[Key] = set()
        self._keys: set[Key] = set()
        self._ensured: dict[ast.AST, list[_Checked]] = {}
        self._globals: set[Key] = set()
        self._read()

    # --- names ---------------------------------------------------------------------------------
    def _read(self) -> None:
        nodes = [self.tree]
        for node in nodes:
            for child in ast.iter_child_nodes(node):
                self.parent[child] = node
                nodes.append(child)  # type: ignore[arg-type]
        for node in nodes:
            if isinstance(node, ast.Global):
                self._globals |= {(self.scope(node), name) for name in node.names}
        stores: list[ast.AST] = []
        loads: list[ast.Name] = []
        for node in nodes:
            if isinstance(node, ast.Name):
                if isinstance(node.ctx, ast.Load):
                    loads.append(node)
                else:
                    self._bind(node, node.id, self._value_of(node))
            elif isinstance(node, (ast.Attribute, ast.Subscript)):
                if not isinstance(node.ctx, ast.Load):
                    stores.append(node)
                elif isinstance(node, ast.Attribute) and node.attr == "modules":
                    self.rewired = True
            elif isinstance(node, ast.arg):
                self._bind(node, node.arg, _Binding("param"))
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self.defined.add(node.name)
                self._bind(self.parent[node], node.name, _Binding("def", node))
            elif isinstance(node, ast.Import):
                for a in node.names:
                    name = a.name if a.asname else a.name.split(".")[0]
                    self._bind(node, a.asname or name, _Binding("import", name=name))
            elif isinstance(node, ast.ImportFrom):
                for a in node.names:
                    self.rewired |= a.name == "*"
                    module = "." * node.level + (node.module or "")
                    self._bind(
                        node, a.asname or a.name, _Binding("import", name=f"{module}.{a.name}"))
            elif isinstance(node, ast.Nonlocal):
                self.rewired = True
            elif isinstance(node, _LOOPS):
                self._loops.append(node)
            elif isinstance(node, (ast.Yield, ast.YieldFrom)):
                self._generators.add(self.scope(node))
            elif isinstance(node, ast.Call):
                self.calls.append(node)
                called = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
                if called in _REWIRES and not (
                    called == "compile" and isinstance(node.func, ast.Attribute)  # re.compile
                ):
                    self.rewired = True
            else:  # `except E as name`, `case [*name]`
                name = getattr(node, "name", None) or getattr(node, "rest", None)
                if isinstance(name, str) and not isinstance(node, ast.alias):
                    self._bind(node, name, _Binding("other"))
        # `r._content = b`, `PINS["x"] = d`, `hashlib.sha256 = f`: the name no longer holds what
        # it was given. Setting an environment variable is not that.
        for node in stores:
            root = _root(node)
            if ast.unparse(node.value) == "os.environ":  # type: ignore[attr-defined]
                continue
            if isinstance(root, ast.Name):
                key = self.key(root)
                if key is not None:
                    self.bound[key].append(_Binding("other"))
        for name_node in loads:
            key = self.key(name_node)
            if key is not None:
                self.loads[key] = self.loads.get(key, 0) + 1
        for call in self.calls:
            func = call.func
            if isinstance(func, ast.Name) and (key := self.key(func)) is not None:
                self._calls_of.setdefault(key, []).append(call)
            elif isinstance(func, ast.Attribute) and func.attr in _MUTATES \
                    and isinstance(root := _root(func), ast.Name) \
                    and (key := self.key(root)) is not None:
                self._mutated.add(key)
                if func.attr == "update" and func.value is root:
                    self._updates.setdefault(key, []).append(call)

    def scope(self, node: ast.AST) -> ast.AST:
        while not isinstance(node, _SCOPES):
            node = self.parent[node]
        return node

    def _bind(self, at: ast.AST, name: str, binding: _Binding) -> None:
        scope = self.scope(at)
        if (scope, name) in self._globals:
            scope = self.tree
        self.bound.setdefault((scope, name), []).append(binding)

    def _value_of(self, name: ast.Name) -> _Binding:
        parent = self.parent[name]
        if isinstance(parent, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and parent.value:
            return _Binding("value", parent.value)
        if isinstance(parent, ast.Tuple) and isinstance(self.parent[parent], ast.Assign):
            return _Binding("element", self.parent[parent].value)  # type: ignore[attr-defined]
        if isinstance(parent, ast.withitem):
            return _Binding("with", parent.context_expr)
        return _Binding("other")

    def key(self, name: ast.Name) -> Key | None:
        """The variable ``name`` is, or None for a builtin."""
        scope = self.scope(name)
        while True:
            if (scope, name.id) in self.bound:
                return scope, name.id
            if scope is self.tree:
                return None
            scope = self.scope(self.parent[scope])

    def only(self, name: ast.Name) -> _Binding | None:
        """What ``name`` holds, when the file gives it one value in one place."""
        key = self.key(name)
        bound = self.bound[key] if key is not None else []
        return bound[0] if len(bound) == 1 else None

    def called(self, func: ast.AST) -> str:
        """``hashlib.sha256`` for what the file's imports make of ``func``, ``builtins.open``,
        ``.read`` for a method of some value, or "" for a function this cannot name."""
        parts: list[str] = []
        while isinstance(func, ast.Attribute):
            parts.append(func.attr)
            func = func.value
        method = f".{parts[0]}" if parts else ""
        if not isinstance(func, ast.Name):
            return method
        key = self.key(func)
        if key is None:
            return ".".join(["builtins", func.id, *reversed(parts)])
        bound = self.bound[key]
        if any(b.kind == "import" for b in bound):
            same = len({(b.kind, b.name) for b in bound}) == 1
            return ".".join([bound[0].name, *reversed(parts)]) if same else ""
        return method

    def function(self, call: ast.AST) -> ast.FunctionDef | None:
        """The function of this file that ``call`` calls."""
        if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Name):
            return None
        held = self.only(call.func)
        f = held.node if held is not None and held.kind == "def" else None
        if not isinstance(f, ast.FunctionDef) or f.decorator_list or f in self._generators:
            return None  # calling a generator runs none of its body
        return f

    @staticmethod
    def argument(
        f: ast.FunctionDef | ast.AsyncFunctionDef, call: ast.Call, name: str
    ) -> ast.AST | None:
        """What ``call`` gives the parameter ``name`` of ``f``."""
        if any(isinstance(a, ast.Starred) for a in call.args):
            return None
        for k in call.keywords:
            if k.arg == name:
                return k.value
        names = [a.arg for a in [*f.args.posonlyargs, *f.args.args]]
        at = names.index(name) if name in names else len(call.args)
        return call.args[at] if at < len(call.args) else None

    # --- what an expression is -------------------------------------------------------------------
    def constant(self, node: ast.AST | None, depth: int = 0) -> bool:
        """A value written in the file: a literal, an entry of a literal table, or a parameter that
        every call in the file gives such a value."""
        if node is None or depth > _MAX_DEPTH:
            return False
        if isinstance(node, ast.Constant):
            return node.value is not None
        if isinstance(node, ast.BinOp):
            return self.constant(node.left, depth + 1) and self.constant(node.right, depth + 1)
        if isinstance(node, ast.IfExp):
            return self.constant(node.body, depth + 1) and self.constant(node.orelse, depth + 1)
        if isinstance(node, ast.Dict):
            return all(self.constant(v, depth + 1) for v in node.values)
        if isinstance(node, (ast.Tuple, ast.List)):
            return all(self.constant(v, depth + 1) for v in node.elts)
        if isinstance(node, ast.Subscript):
            return self.constant(node.value, depth + 1)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            plain = node.func.attr in _SAME_TEXT and not node.args
            entry = node.func.attr == "get" and len(node.args) == 1
            return (plain or entry) and self.constant(node.func.value, depth + 1)
        if not isinstance(node, ast.Name):
            return False
        held = self.only(node)
        if held is None or self.key(node) in self._mutated:
            return False
        if held.kind in ("value", "element"):
            return self.constant(held.node, depth + 1)
        if held.kind != "param":
            return False
        f = self.scope(node)
        key = (self.tree, getattr(f, "name", ""))
        sites = self._calls_of.get(key, [])
        return (
            isinstance(f, ast.FunctionDef) and 0 < len(sites) <= _MAX_ASKED
            and len(sites) == self.loads.get(key, 0)
            and all(self.function(c) is f for c in sites)
            and all(self.constant(self.argument(f, c, node.id), depth + 1) for c in sites)
        )

    def path(self, node: ast.AST | None, depth: int = 0) -> Key | None:
        """The file a path expression names: by what is written, or by the variable holding it."""
        if node is None or depth > _MAX_DEPTH:
            return None
        if isinstance(node, ast.Constant):
            return _literal_path(node.value) if isinstance(node.value, str) else None
        if isinstance(node, ast.Call):
            if len(node.args) == 1 and not node.keywords and self.called(node.func) in _WRAPPERS:
                return self.path(node.args[0], depth + 1)
            if isinstance(node.func, ast.Attribute) and node.func.attr in _SAME_PATH:
                return self.path(node.func.value, depth + 1)
            return None
        if not isinstance(node, ast.Name):
            return None
        held = self.only(node)
        if held is None or held.kind not in ("value", "element", "param", "with"):
            return None
        inner = self.path(held.node, depth + 1) if held.kind == "value" else None
        return inner or self.key(node)

    def _opened(self, node: ast.AST, modes: tuple[str, ...]) -> Key | None:
        """The file ``open(path, mode)`` or ``path.open(mode)`` opens in one of ``modes``."""
        if not isinstance(node, ast.Call):
            return None
        method = isinstance(node.func, ast.Attribute) and node.func.attr == "open"
        if self.called(node.func) == "builtins.open":
            target, rest = (node.args[0] if node.args else None), node.args[1:]
        elif method and "open" not in self.defined:
            target, rest = node.func.value, node.args  # type: ignore[attr-defined]
        else:
            return None
        rest = rest + [k.value for k in node.keywords if k.arg == "mode"]
        if not rest or not isinstance(rest[0], ast.Constant) or rest[0].value not in modes:
            return None
        return self.path(target)

    def _handle(self, node: ast.AST) -> tuple[Key, Pos] | None:
        """The file behind a handle opened to read bytes, given that the handle is used once: a
        second read of it returns nothing."""
        at = _start(node)
        if isinstance(node, ast.Name):
            held = self.only(node)
            if held is None or held.kind not in ("with", "value") or held.node is None \
                    or self.loads.get(self.key(node), 0) != 1:  # type: ignore[arg-type]
                return None
            node = held.node
            at = min(at, _start(node))
        key = self._opened(node, ("rb",))
        return (key, at) if key is not None else None

    def content(self, node: ast.AST | None, depth: int = 0) -> _Checked | None:
        """The whole content of a file, or the bytes of a response, that an expression gives."""
        if node is None or depth > _MAX_DEPTH:
            return None
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and not node.args:
            if node.func.attr == "read":
                handle = self._handle(node.func.value)
                return _Checked("path", *handle) if handle else None
            if node.func.attr == "read_bytes" and "read_bytes" not in self.defined:
                key = self.path(node.func.value)
                return _Checked("path", key, _start(node)) if key else None
            return None
        if isinstance(node, ast.Attribute) and node.attr == "content":
            name = node.value
            if isinstance(name, ast.Name) and self.only(name) is not None:
                scope, held_by = self.key(name)  # type: ignore[misc]
                return _Checked("bytes", (scope, f"{held_by}.content"), _start(node))
            return None
        if not isinstance(node, ast.Name):
            return None
        held = self.only(node)
        if held is None:
            return None
        key = self.key(node)
        if held.kind == "param":
            return _Checked("bytes", key, _start(node))  # type: ignore[arg-type]
        if held.kind != "value":
            return None
        known = self.content(held.node, depth + 1)
        if known is not None:
            return known
        value = held.node
        reply = isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) \
            and value.func.attr == "read" and not value.args
        if not reply or _start(value) > _start(node):  # type: ignore[arg-type]
            return None
        return _Checked("bytes", key, _start(node))  # type: ignore[arg-type]

    def digest(self, node: ast.AST | None, depth: int = 0) -> _Checked | None:
        """The content whose SHA-2 or SHA-3 digest an expression is."""
        if node is None or depth > _MAX_DEPTH:
            return None
        if isinstance(node, ast.Name):
            held = self.only(node)
            if held is None or held.kind != "value":
                return None
            return self.digest(held.node, depth + 1)
        if not isinstance(node, ast.Call):
            return None
        f = self.function(node)
        if f is not None:
            returns = self._returns(f)
            if len(returns) != 1:
                return None
            return self._translated(self.digest(returns[0].value, depth + 1), f, node)
        if not isinstance(node.func, ast.Attribute) or node.args:
            return None
        if node.func.attr in _SAME_TEXT:
            return self.digest(node.func.value, depth + 1)
        if node.func.attr not in ("hexdigest", "digest"):
            return None
        return self._hashed(node.func.value, _start(node))

    def _hashed(self, node: ast.AST, before: Pos) -> _Checked | None:
        """The content a hash object was given, by the time ``before``."""
        name = node if isinstance(node, ast.Name) else None
        if name is not None:
            held = self.only(name)
            if held is None or held.kind != "value":
                return None
            node = held.node  # type: ignore[assignment]
        if not isinstance(node, ast.Call):
            return None
        called, args = self.called(node.func), list(node.args)
        if called == "hashlib.file_digest" and len(args) == 2:
            handle = self._handle(args[0])
            known = self._is_hash(args[1])
            return _Checked("path", *handle) if handle and known else None
        if called == "hashlib.new" and args and self._is_hash(args[0]):
            args = args[1:]
        elif not called.startswith("hashlib.") or called[8:] not in _HASHES:
            return None
        if args:
            return self.content(args[0])
        return self._updated(name, before) if name is not None else None

    def _is_hash(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Constant):
            return node.value in _HASHES
        called = self.called(node)
        return called.startswith("hashlib.") and called[8:] in _HASHES

    def _updated(self, name: ast.Name, before: Pos) -> _Checked | None:
        """What ``h.update(...)`` was given, in a step that is always taken."""
        key = self.key(name)
        for call in self._updates.get(key, [])[:_MAX_ASKED]:  # type: ignore[arg-type]
            if len(call.args) != 1 or _end(call) >= before \
                    or not isinstance(self.parent[call], ast.Expr):
                continue
            step = self.parent[call]
            loop = self.parent[step]
            if isinstance(loop, (ast.For, ast.While)):
                handle = self._chunks(loop, step, call.args[0])
                found = _Checked("path", *handle) if handle else None
                step = loop
            else:
                found = self.content(call.args[0])
            if found is not None and self._always(step):
                return found
        return None

    def _always(self, step: ast.AST) -> bool:
        """The step stands in its function's own sequence, at most inside ``with open(...)``."""
        up = self.parent[step]
        while isinstance(up, ast.With):
            if any(self._opened(i.context_expr, ("rb",)) is None for i in up.items):
                return False
            up = self.parent[up]
        return isinstance(up, _SCOPES)

    def _chunks(self, loop: ast.For | ast.While, step: ast.AST, chunk: ast.AST) \
            -> tuple[Key, Pos] | None:
        """The file a loop reads to its end, piece by piece, where ``step`` takes each piece."""
        if not isinstance(chunk, ast.Name):
            return None
        read: ast.AST | None = None
        if isinstance(loop, ast.For):
            it = loop.iter
            if loop.body == [step] and isinstance(it, ast.Call) and len(it.args) == 2 \
                    and self.called(it.func) == "builtins.iter" \
                    and isinstance(it.args[1], ast.Constant) and it.args[1].value == b"" \
                    and isinstance(loop.target, ast.Name) and loop.target.id == chunk.id:
                read = it.args[0]
                if isinstance(read, ast.Lambda):
                    read = read.body
                elif isinstance(read, ast.Call) and len(read.args) == 2 \
                        and self.called(read.func) == "functools.partial":
                    read = ast.Call(func=read.args[0], args=[read.args[1]], keywords=[])
        elif isinstance(loop.test, ast.NamedExpr):
            if loop.body == [step] and loop.test.target.id == chunk.id:
                read = loop.test.value
        elif isinstance(loop.test, ast.Constant) and loop.test.value and len(loop.body) == 3:
            take, stop, last = loop.body
            if last is step and isinstance(take, ast.Assign) and isinstance(stop, ast.If) \
                    and ast.unparse(take.targets[0]) == chunk.id \
                    and ast.unparse(stop.test) == f"not {chunk.id}" \
                    and len(stop.body) == 1 and isinstance(stop.body[0], ast.Break) \
                    and not stop.orelse:
                read = take.value
        if not isinstance(read, ast.Call) or not isinstance(read.func, ast.Attribute) \
                or read.func.attr != "read" or len(read.args) != 1 or not self._size(read.args[0]):
            return None
        return self._handle(read.func.value)

    def _size(self, node: ast.AST | None, depth: int = 0) -> bool:
        """A number of bytes above zero: ``read(0)`` returns nothing at once."""
        if node is None or depth > _MAX_DEPTH:
            return False
        if isinstance(node, ast.Constant):
            return isinstance(node.value, int) and node.value > 0
        if isinstance(node, ast.BinOp):
            return isinstance(node.op, (ast.Mult, ast.LShift, ast.Pow)) \
                and self._size(node.left, depth + 1) and self._size(node.right, depth + 1)
        if isinstance(node, ast.Name):
            held = self.only(node)
            return held is not None and held.kind == "value" and self._size(held.node, depth + 1)
        return False

    # --- checks ----------------------------------------------------------------------------------
    def _returns(self, f: ast.FunctionDef) -> list[ast.Return]:
        return [n for n in ast.walk(f) if isinstance(n, ast.Return) and self.scope(n) is f]

    def _translated(
        self, found: _Checked | None, f: ast.FunctionDef, call: ast.Call
    ) -> _Checked | None:
        """What was checked inside ``f``, as the caller names it."""
        if found is None:
            return None
        scope, name = found.key
        if scope is not f:
            return replace(found, at=_start(call))
        given = self.argument(f, call, name)
        if found.kind == "bytes":
            known = self.content(given)
            return replace(known, at=min(known.at, _start(call))) if known else None
        key = self.path(given)
        return _Checked("path", key, _start(call)) if key is not None else None

    def _match(self, test: ast.AST, holds: bool, depth: int = 0) -> list[_Checked]:
        """The content that must equal its pinned hash when ``test`` is ``holds``."""
        if depth > _MAX_DEPTH:
            return []
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self._match(test.operand, not holds, depth + 1)
        if isinstance(test, ast.BoolOp):
            if isinstance(test.op, ast.And) is not holds:
                return []
            return [c for v in test.values for c in self._match(v, holds, depth + 1)]
        sides: list[ast.AST] = []
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            if isinstance(test.ops[0], ast.Eq if holds else ast.NotEq):
                sides = [test.left, test.comparators[0]]
        elif isinstance(test, ast.Name):
            held = self.only(test)
            if held is not None and held.kind == "value" and held.node is not None:
                return self._match(held.node, holds, depth + 1)
        elif isinstance(test, ast.Call) and holds:
            if self.called(test.func) in _COMPARE and len(test.args) == 2:
                sides = list(test.args)
            else:
                f = self.function(test)
                found = self._true_means(f, depth) if f is not None else []
                return [c for c in (self._translated(x, f, test) for x in found) if c]  # type: ignore[arg-type]
        for a, b in (sides, sides[::-1]) if sides else ():
            found_here = self.digest(a)
            if found_here is not None and self.constant(b):
                return [found_here]
        return []

    def _true_means(self, f: ast.FunctionDef, depth: int) -> list[_Checked]:
        """What is known to match when ``f`` returns something true."""
        returns = self._returns(f)
        last = f.body[-1]
        if last not in returns:
            return []

        def false(r: ast.Return) -> bool:
            return r.value is None or (isinstance(r.value, ast.Constant) and not r.value.value)

        if all(false(r) for r in returns if r is not last):
            found = self._match(last.value, True, depth + 1) if last.value else []  # type: ignore[attr-defined]
            if found:
                return found
        for step in self._steps(f.body, returning=False):
            if isinstance(step, ast.If) and self._stops(step.body, returning=False) is False:
                end = step.body[-1]
                before = [r for r in returns if _start(r) < _start(step)]
                if isinstance(end, ast.Return) and false(end) and all(false(r) for r in before):
                    found = self._match(step.test, False, depth + 1)
                    if found:
                        return found
        return []

    def _stops(self, body: list[ast.stmt], *, returning: bool) -> bool:
        """The block never reaches what follows it. ``returning``: a return counts as that."""
        last = body[-1] if body else None
        if isinstance(last, (ast.Raise, ast.Continue, ast.Break)):
            return True
        if isinstance(last, ast.Return):
            return returning
        return isinstance(last, ast.Expr) and isinstance(last.value, ast.Call) \
            and self.called(last.value.func) in _EXITS

    def _steps(self, body: list[ast.stmt], *, returning: bool) -> Iterator[ast.stmt]:
        """The statements of a block in order, with those under ``with open(path, "rb")`` and of
        a ``try`` whose every handler gives up: what follows runs only after all of them."""
        for step in body:
            yield step
            if isinstance(step, ast.With) and all(
                self._opened(i.context_expr, ("rb",)) is not None for i in step.items
            ):
                yield from self._steps(step.body, returning=returning)
            elif isinstance(step, ast.Try) and not step.finalbody and all(
                self._stops(h.body, returning=returning) for h in step.handlers
            ):
                yield from self._steps(step.body, returning=returning)

    def _checks(self, step: ast.stmt, *, returning: bool) -> list[_Checked]:
        """The content that matches its pinned hash whenever the statement after ``step`` runs."""
        if isinstance(step, ast.If):
            found = self._match(step.test, False) if self._stops(
                step.body, returning=returning) else []
            if self._stops(step.orelse, returning=returning):
                found = found + self._match(step.test, True)
            return found
        if isinstance(step, ast.Assert):
            return self._match(step.test, True)
        call = step.value if isinstance(step, (ast.Expr, ast.Assign)) else None
        f = self.function(call) if call is not None else None
        if f is None or not isinstance(call, ast.Call):
            return []
        out: list[_Checked] = []
        returns = self._returns(f)
        for found_inside in self._ensures(f):
            # The caller goes on after the call; what the call did is already accounted for.
            known = self._translated(found_inside, f, call)
            if known is not None:
                out.append(replace(known, at=_end(call)))
            target = step.targets[0] if isinstance(step, ast.Assign) else None
            if isinstance(target, ast.Name) and found_inside.kind == "path" \
                    and len(returns) == 1 and returns[0] is f.body[-1] \
                    and self.path(returns[0].value) == found_inside.key:
                key = self.path(target)
                if key is not None:
                    out.append(_Checked("path", key, _end(call)))
        return out

    def _ensures(self, f: ast.FunctionDef) -> list[_Checked]:
        """The content that matches its pinned hash whenever ``f`` returns."""
        if f not in self._ensured:
            self._ensured[f] = []  # a function that calls itself ensures nothing
            first = min((_start(r) for r in self._returns(f)), default=_end(f))
            steps = [(s, True) for s in self._steps(f.body, returning=False)]
            checks = [
                c for s, _ in steps if _start(s) < first for c in self._checks(s, returning=False)
            ]
            out = [c for c in checks if c.kind == "bytes"]
            keys = [c.key for c in checks if c.kind == "path"]
            keys += [w[1] for s, _ in steps if _start(s) < first and (w := self._written(s))]
            for key in dict.fromkeys(keys):
                if self._holds(key, checks, steps, _end(f), returning=False):
                    out.append(_Checked("path", key, _start(f)))
            self._ensured[f] = out
        return self._ensured[f]

    def _written(self, step: ast.AST) -> tuple[Key, Key] | None:
        """``(bytes, path)`` when the statement writes bytes held by a name to a file, whole."""
        opened: ast.AST | None = None
        if isinstance(step, ast.With) and len(step.items) == 1 and len(step.body) == 1:
            opened = step.items[0].context_expr
            handle = step.items[0].optional_vars
            step = step.body[0]
            call = step.value if isinstance(step, ast.Expr) else None
            if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                    and isinstance(handle, ast.Name) and isinstance(call.func.value, ast.Name)
                    and call.func.value.id == handle.id):
                return None
        elif isinstance(step, ast.Expr) and isinstance(step.value, ast.Call):
            call = step.value
        else:
            return None
        if not isinstance(call.func, ast.Attribute) or len(call.args) != 1:
            return None
        if call.func.attr == "write":
            key = self._opened(opened or call.func.value, ("wb",))
        elif call.func.attr == "write_bytes" and opened is None \
                and "write_bytes" not in self.defined:
            key = self.path(call.func.value)
        else:
            return None
        data = self.content(call.args[0])
        if key is None or data is None or data.kind != "bytes":
            return None
        return data.key, key

    # --- the start -------------------------------------------------------------------------------
    def _holds(
        self, key: Key, checks: list[_Checked], steps: list[tuple[ast.AST, bool]], until: Pos,
        *, returning: bool = True,
    ) -> bool:
        """The file at ``key`` still has the checked content at ``until``. ``steps``: what runs
        before that, and whether each part always does. ``returning``: a return gives up."""
        for c in checks:
            if c.kind == "path" and c.key == key:
                around = [s for s, _ in steps if _start(s) <= c.at <= _end(s)]
                looped = any(
                    _start(s) <= _start(loop) < c.at < _end(loop)
                    for s in around for loop in self._loops
                )  # its last turn may have fetched again and stopped before the hash
                if around and not looped and self._bound_before(key, c.at) \
                        and self._quiet(steps, c.at, until, returning):
                    return True
            elif c.kind == "bytes":
                for s, always in steps:
                    if always and self._written(s) == (c.key, key) \
                            and self._quiet(steps, _end(s), until, returning):
                        return True
        return False

    def _bound_before(self, key: Key, at: Pos) -> bool:
        """The path is not given its value between the check and the start (in a loop it could)."""
        bound = self.bound.get(key, []) if isinstance(key[0], ast.AST) else []
        return all(b.node is None or b.kind != "value" or _start(b.node) < at
                   or key[0] is self.tree for b in bound)

    def _quiet(
        self, steps: list[tuple[ast.AST, bool]], since: Pos, until: Pos, returning: bool
    ) -> bool:
        """Nothing that runs in ``steps`` between the two places could replace a file."""
        return all(
            self._harmless(step, since, until, returning=returning)
            for step, _ in steps if _end(step) > since and _start(step) < until
        )

    def _harmless(
        self, root: ast.AST, since: Pos, until: Pos, depth: int = 0, *, returning: bool
    ) -> bool:
        todo = [(root, True)]
        while todo:
            node, final = todo.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue  # defined here, not run here
            if isinstance(node, (ast.Await, ast.Yield, ast.YieldFrom, ast.ClassDef)):
                return False
            # Inside a try, a with or a loop, giving up may still lead on to the start.
            final = final and not isinstance(node, (*_LOOPS, ast.With)) \
                and not type(node).__name__.startswith("Try")
            if final and isinstance(node, ast.If) and self._stops(node.body, returning=returning):
                todo += [(n, final) for n in (node.test, *node.orelse)]  # that branch is the end
                continue
            here = getattr(node, "lineno", None) is None or since <= _start(node) < until
            if here and isinstance(node, (ast.Import, ast.ImportFrom)):
                module = getattr(node, "module", None)
                names = [module or ""] if isinstance(node, ast.ImportFrom) else [
                    a.name for a in node.names]
                if any(n.split(".")[0] not in sys.stdlib_module_names for n in names):
                    return False
            if here and isinstance(node, ast.Call) and not self._harmless_call(node, depth):
                return False
            todo += [(n, final) for n in ast.iter_child_nodes(node)]
        return True

    def _harmless_call(self, call: ast.Call, depth: int) -> bool:
        called = self.called(call.func)
        if called == "builtins.open" or called == ".open":
            return self._opened(call, ("rb",)) is not None
        if called in _HARMLESS or called.endswith(("Error", "Exception", "builtins.SystemExit")):
            return called in _HARMLESS or called.startswith("builtins.")
        if called.startswith((".", "stat.", "hashlib.")):
            name = called.rsplit(".", 1)[-1]
            return called[0] != "." or (
                called.count(".") == 1 and name in _HARMLESS_METHODS and name not in self.defined)
        if self._starts_process(call) and call.args and isinstance(
            call.args[0], (ast.List, ast.Tuple)
        ) and call.args[0].elts and not any(k.arg in _CHANGES_THE_FILE for k in call.keywords):
            # The checked file itself, or what marks it as a program.
            first = call.args[0].elts[0]
            marks = isinstance(first, ast.Constant) and first.value in _MARKERS
            return marks or self.path(first) in self._keys
        f = self.function(call)
        return f is not None and depth < 3 and all(
            self._harmless(s, (0, 0), _end(f), depth + 1, returning=False) for s in f.body
        )

    def _before(self, run: ast.Call) -> tuple[list[tuple[ast.AST, bool]], list[_Checked]] | None:
        """What always runs before ``run`` in its function (back to the start of the innermost loop
        around it), and what is known to match its pinned hash by then."""
        steps: list[tuple[ast.AST, bool]] = []
        checks: list[_Checked] = []
        node: ast.AST = run
        while not isinstance(node, _SCOPES):
            up = self.parent[node]
            if isinstance(up, (ast.Lambda, ast.ClassDef, *_COMPREHENSIONS)):
                return None
            block = next((
                b for b in (getattr(up, n, None) for n in ("body", "orelse", "finalbody"))
                if isinstance(b, list) and any(s is node for s in b)
            ), None)
            if block is not None:
                at = next(i for i, s in enumerate(block) if s is node)
                for step in self._steps(block[:at], returning=True):
                    steps.append((step, True))
                    checks += self._checks(step, returning=True)
                if isinstance(up, ast.If):
                    steps.append((up.test, True))
                    checks += self._match(up.test, block is up.body)
                elif isinstance(up, ast.With):
                    steps += [(i.context_expr, True) for i in up.items]
            if isinstance(up, _LOOPS):
                return steps, checks
            if block is None or type(up).__name__.startswith("Try"):
                # What the same statement does first, and the parts of a `try` before this one.
                steps += [
                    (n, False) for n in ast.iter_child_nodes(up)
                    if hasattr(n, "lineno") and _end(n) <= _start(node) and n not in (block or [])
                ]
            node = up
        return steps, checks

    def _names_file(self, call: ast.Call, target: str, keys: set[Key]) -> list[ast.AST]:
        """The places in the arguments of ``call`` that name the target, also through a command
        put together first (``cmd = [path, "/S"]``)."""
        found: list[ast.AST] = []
        written = [text for kind, text in keys if kind == "lit"]
        todo: list[tuple[ast.AST, int]] = [(a, 0) for a in call.args]
        todo += [(k.value, 0) for k in call.keywords]
        while todo:
            node, hops = todo.pop()
            if isinstance(node, ast.Name):
                key = self.path(node)
                if node.id == target or (key is not None and key in keys):
                    found.append(node)
                    continue
                held = self.only(node)
                if held is not None and held.kind == "value" and hops < 3 and isinstance(
                    held.node, (ast.List, ast.Tuple, ast.JoinedStr, ast.BinOp)
                ):
                    todo.append((held.node, hops + 1))
            elif isinstance(node, ast.Constant):
                if isinstance(node.value, str):
                    plain = node.value.replace("\\", "/")
                    found += [node] if any(text in plain for text in written) else []
            else:
                todo += [(n, hops) for n in ast.iter_child_nodes(node)]
        return found

    def _started(self, node: ast.AST, run: ast.Call, keys: set[Key]) -> Key | None:
        """The file a command starts where ``node`` names it; None when the name is only a part of
        the path (``path + ".new"``)."""
        up = self.parent[node]
        if isinstance(node, ast.Constant):
            words = [_literal_path(str(node.value))]
            words += [_literal_path(w.strip("\"'")) for w in str(node.value).split()]
            if isinstance(up, (ast.JoinedStr, ast.BinOp)):
                return None
            return next((w for w in words if w in keys), None)
        key = self.path(node)
        while (isinstance(up, ast.Attribute) and up.attr in _SAME_PATH) \
                or (isinstance(up, ast.Call) and up is not run and self.path(up) == key):
            up = self.parent[up]
        if isinstance(up, ast.FormattedValue):
            whole = self.parent[up]
            parts = whole.values if isinstance(whole, ast.JoinedStr) else []
            at = next((i for i, p in enumerate(parts) if p is up), 0)
            left = parts[at - 1] if at else None
            right = parts[at + 1] if at + 1 < len(parts) else None
            for side, edge in ((left, -1), (right, 0)):
                if side is not None and not (
                    isinstance(side, ast.Constant) and str(side.value)[edge] in " \"'"
                ):
                    return None
            return key
        return key if up is run or isinstance(up, (ast.List, ast.Tuple, ast.keyword)) else None

    def verified(self, target: str, literal: bool, line: int) -> bool:
        """Every start of the download saved as ``target`` (a path or a name), the one on
        ``line`` among them, comes after a check of its hash."""
        if self.rewired:
            return False
        starts = [c for c in self.calls if self._starts_process(c)]
        written = {_literal_path(target)} if literal else set()
        keys = written | {
            key for c in starts if c.lineno <= line <= (c.end_lineno or c.lineno)
            for n in self._names_file(c, target, written) if (key := self.path(n)) is not None
        }
        self._keys = keys
        self._ensured = {}
        named_in = [(c, named) for c in starts if (named := self._names_file(c, target, keys))]
        if len(named_in) > _MAX_ASKED:
            return False
        seen = False
        for call, named in named_in:
            if any(k.arg in _CHANGES_THE_FILE for k in call.keywords):
                return False
            before = self._before(call)
            if before is None:
                return False
            steps, checks = before
            steps = [*steps, *((a, True) for a in call.args)]
            for node in named:
                key = self._started(node, call, keys)
                if key is None or not self._holds(key, checks, steps, _end(call)):
                    return False
            seen = seen or call.lineno <= line <= (call.end_lineno or call.lineno)
        return seen and self._handed_on(target, keys, starts)

    def _handed_on(self, target: str, keys: set[Key], starts: list[ast.Call]) -> bool:
        """No function of the file that starts what it is given gets the download unchecked."""
        inside: dict[ast.AST, list[ast.Call]] = {}
        for c in starts:
            inside.setdefault(self.scope(c), []).append(c)
        asked = 0
        meant = [
            (c, b.node) for c in self.calls if isinstance(c.func, ast.Name)
            for b in self.bound.get(self.key(c.func), [])  # type: ignore[arg-type]
            if b.node in inside
        ]  # of a name defined twice, either function
        for call, f in meant:
            if not isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for a in f.args.args:
                given = self.argument(f, call, a.arg)
                if not isinstance(given, ast.AST) or self.path(given) not in keys:
                    continue
                asked += 1
                before = self._before(call)
                if asked > _MAX_ASKED or before is None:
                    return False
                own: Key = (f, a.arg)
                for c in inside[f]:
                    if not self._names_file(c, a.arg, {own}):
                        continue
                    here = self._before(c)
                    if here is not None and self._holds(own, here[1], here[0], _start(c)):
                        continue  # the function checks it itself
                    if not self._holds(self.path(given), before[1], before[0], _start(call)):  # type: ignore[arg-type]
                        return False
        return True

    @staticmethod
    def _starts_process(call: ast.Call) -> bool:
        name = getattr(call.func, "attr", None) or getattr(call.func, "id", None) or ""
        return name in _PROCESS_CALLS or name.startswith(("exec", "spawn"))


class VerifiedDownloads:
    """The checks of one Python file, read from its syntax tree the first time one is asked for."""

    def __init__(self, text: str) -> None:
        self._text = text
        self._reader: _Reader | None = None
        self._failed = len(text) > _MAX_TEXT
        self._asked = 0

    def runs_only_verified(self, hit: DownloadRun, line: int) -> bool:
        """Whether the download of ``hit``, started on ``line``, is always checked first."""
        if self._reader is None and not self._failed:
            try:
                self._reader = _Reader(ast.parse(self._text))
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                self._failed = True
        self._asked += 1
        if self._reader is None or not hit.target or self._asked > _MAX_ASKED:
            return False
        try:
            return self._reader.verified(hit.target, hit.literal, line)
        except RecursionError:
            return False
