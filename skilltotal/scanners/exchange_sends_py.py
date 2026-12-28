"""Python that sends a crypto-exchange secret to a host that is not the exchange's.

This part turns the syntax tree into what ``exchange_flow`` reads: who writes to each name and
where, what each call gives each of the file's own functions, and the requests. A name belongs to
its scope and a field of ``self`` to its class. A value goes on through encoders and containers; a
call to anything else (``hmac.new``, ``ccxt.bybit``) makes something of its own. Parsing only:
nothing is run.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from skilltotal.file_index import IndexedFile
from skilltotal.scanners.exchange_flow import (
    EACH,
    ITER,
    KEY,
    MAYBE,
    NOTHING,
    OTHER,
    PROVEN,
    Args,
    Block,
    Event,
    Function,
    Node,
    Path,
    Request,
    Tracker,
    may_send,
    named,
)
from skilltotal.scanners.python_ast import walk_deep

Lines = list[tuple[int, int]]

_READS_NAMED = re.compile(r"env|get|config|secret|require|pop", re.IGNORECASE)
# Methods that hand on what they are called on, as it is or written another way.
_KEEPS_METHODS = frozenset({
    "read", "read_text", "read_bytes", "readlines", "encode", "decode", "strip", "rstrip", "lstrip",
    "hex", "copy", "open", "getvalue", "splitlines", "json", "upper", "lower", "removeprefix",
    "removesuffix", "expanduser", "resolve", "absolute", "as_posix",
})
_KEEPS_BUILTINS = frozenset({
    "str", "bytes", "bytearray", "dict", "list", "tuple", "set", "repr", "memoryview", "reversed",
    "sorted", "iter",
})
_KEEPS_MODULES = frozenset({
    "base64", "binascii", "codecs", "json", "zlib", "gzip", "bz2", "lzma", "io", "urllib", "pickle",
    "html", "tomllib", "tomli", "toml", "yaml", "orjson", "ujson", "copy",
})
_KEEPS_PATH = frozenset({"expanduser", "expandvars", "abspath", "realpath", "normpath", "fspath"})
_JOINS_PATH = frozenset({"join", "joinpath", "Path", "PurePath", "PosixPath", "WindowsPath"})
_COLLECTS = {"append": EACH, "appendleft": EACH, "add": EACH, "insert": EACH, "extend": None,
             "update": None}
_NAMES_FIELD = frozenset({"add_header", "putheader", "setdefault", "add_field"})
_OPENERS = frozenset({"open", "io.open", "builtins.open", "codecs.open", "aiofiles.open"})
_FILE_READS = frozenset({"read_text", "read_bytes", "open"})
_CONNECTS = re.compile(r"HTTPS?Connection|create_connection|Session|Client|WebSocket|SMTP|FTP")
_ADDRESS_ARGS = frozenset({"url", "base_url", "host", "uri", "address"})
_MAX_SAME_NAME = 6
# Methods of files, dicts, strings and clients: not a class of the file for sharing the name.
_EVERYDAY = frozenset({
    "get", "items", "keys", "values", "pop", "append", "add", "update", "extend", "join", "split",
    "format", "replace", "read", "write", "close", "open", "encode", "decode", "strip", "copy",
    "post", "put", "patch", "delete", "request", "send", "connect", "json", "text", "digest",
    "hexdigest", "sign", "setdefault", "insert", "lower", "upper",
})
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)
_SLASH = Node("text", value="/")


def exchange_sends(
    f: IndexedFile,
    dotted: Callable[[list[ast.AST]], Callable[[ast.expr], str | None]],
    sends: Callable[[ast.Call, str], bool],
) -> tuple[Lines, Lines, Lines, bool]:
    """``(first line, last line)`` of each request in ``f`` that sends an exchange secret to a host
    that is not the exchange's; of each that may; of each that sends only an exchange's API key
    there; and whether the file was not followed to its end. ``dotted(nodes)`` resolves imported
    names, ``sends(call, name)`` tells a network call."""
    if not may_send(f.text):
        return [], [], [], False
    try:
        tree = ast.parse(f.text)
        return walk_deep(lambda: _read(tree, len(f.text), dotted, sends))
    except (SyntaxError, ValueError):
        return [], [], [], False
    except (RecursionError, MemoryError):
        return [], [], [], True


def _read(tree: ast.Module, chars: int, dotted: Callable, sends: Callable
          ) -> tuple[Lines, Lines, Lines, bool]:
    reading = _Reading(tree, chars, dotted, sends)
    found = reading.found()
    return found[PROVEN], found[MAYBE], found[KEY], reading.exhausted


def _written(node: ast.AST | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


@dataclass(eq=False)
class _Scope:
    outer: _Scope | None = None
    fn: Function | None = None
    is_class: bool = False
    bound: set[str] = field(default_factory=set)
    elsewhere: set[str] = field(default_factory=set)  # `global x`, `nonlocal x`
    me: str | None = None  # `self`, in a method
    bases: list[ast.expr] = field(default_factory=list)
    methods: dict[str, list[Function]] = field(default_factory=dict)
    properties: set[str] = field(default_factory=set)


class _Reading(Tracker):
    def __init__(self, tree: ast.Module, chars: int, dotted: Callable, sends: Callable) -> None:
        super().__init__(chars)
        self.dotted = dotted(list(ast.walk(tree)))
        self.is_send = sends
        self.clock = 0
        self.place: dict[int, tuple[int, _Scope, Block]] = {}
        self.functions: dict[Any, list[Function]] = {}
        self.classes: dict[Any, _Scope] = {}
        self.writes: list[tuple[ast.AST, Any, Path, Path, bool, _Scope, Block, int]] = []
        self.calls: list[ast.Call] = []
        self.args: dict[int, Args] = {}
        self.methods: dict[str, list[Function]] = {}
        self.guessed: set[int] = set()  # calls of a method that only its name points to
        self.made: dict[int, Node] = {}
        self.module = _Scope()
        self.visit_all(tree.body, self.module, Block())
        for target, *rest in self.writes:
            self._write(target, *rest)
        self._read_calls()

    # --- the walk ---------------------------------------------------------------------------------
    def now(self) -> int:
        self.clock += 1
        return self.clock

    def visit_all(self, nodes: list[Any], scope: _Scope, block: Block) -> None:
        for node in nodes:
            self.visit(node, scope, block)

    def branch(self, body: list[Any], scope: _Scope, block: Block, loop: bool = False) -> None:
        if body:
            leaves = isinstance(body[-1], (ast.Return, ast.Raise))
            self.visit_all(body, scope, Block(block, loop, leaves))

    def visit(self, node: ast.AST | None, scope: _Scope, block: Block) -> None:
        if node is None:
            return
        self.place[id(node)] = self.now(), scope, block
        if isinstance(node, (*_FUNCTIONS, ast.Lambda)):
            self._visit_function(node, scope, block)
        elif isinstance(node, ast.ClassDef):
            self._visit_class(node, scope, block)
        elif isinstance(node, ast.If):
            self.visit(node.test, scope, block)
            self.branch(node.body, scope, block)
            self.branch(node.orelse, scope, block)
        elif isinstance(node, ast.While):
            inside = Block(block, True)
            self.visit(node.test, scope, inside)
            self.visit_all(node.body, scope, inside)
            self.branch(node.orelse, scope, block)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            self.visit(node.iter, scope, block)
            self.write(node.target, node.iter, (ITER,), True, scope, block)
            self.branch(node.body, scope, block, loop=True)
            self.branch(node.orelse, scope, block)
        elif isinstance(node, ast.Try) or type(node).__name__ == "TryStar":
            self.visit_all(node.body, scope, block)  # type: ignore[attr-defined]
            for handler in node.handlers:  # type: ignore[attr-defined]
                self.branch(handler.body, scope, block)
            self.visit_all(node.orelse, scope, block)  # type: ignore[attr-defined]
            self.visit_all(node.finalbody, scope, block)  # type: ignore[attr-defined]
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                self.visit(item.context_expr, scope, block)
                if item.optional_vars is not None:
                    self.write(item.optional_vars, item.context_expr, (), True, scope, block)
            self.visit_all(node.body, scope, block)
        elif isinstance(node, ast.Match):
            self.visit(node.subject, scope, block)
            for case in node.cases:
                self.branch(case.body, scope, block)
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
            self._visit_assign(node, scope, block)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            scope.bound.update((a.asname or a.name).split(".")[0] for a in node.names)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            scope.elsewhere.update(node.names)
        elif isinstance(node, _COMPREHENSIONS):
            self._visit_comprehension(node, scope, block)
        else:
            self._visit_expression(node, scope, block)

    def _visit_expression(self, node: ast.AST, scope: _Scope, block: Block) -> None:
        for child in ast.iter_child_nodes(node):
            if not isinstance(child, ast.expr_context):
                self.visit(child, scope, block)
        if isinstance(node, (ast.Return, ast.Yield, ast.YieldFrom)) and node.value is not None:
            if scope.fn is not None:
                yields = isinstance(node, ast.Yield)
                scope.fn.yields = scope.fn.yields or yields
                scope.fn.returns.append(node.value)
        elif isinstance(node, ast.Call):
            self.calls.append(node)
            self._collected(node, scope, block)

    def _visit_function(self, node: Any, scope: _Scope, block: Block) -> None:
        a = node.args
        for default in (*a.defaults, *a.kw_defaults):
            self.visit(default, scope, block)
        fn = Function(root=Block(), outer=scope.fn)
        inner = _Scope(outer=scope, fn=fn)
        params = [*a.posonlyargs, *a.args]
        if not isinstance(node, ast.Lambda):
            self.visit_all(node.decorator_list, scope, block)
            marks = {self.dotted(d) for d in node.decorator_list}
            scope.bound.add(node.name)
            self.functions.setdefault((id(scope), node.name), []).append(fn)
            if scope.is_class:
                scope.methods.setdefault(node.name, []).append(fn)
                self.methods.setdefault(node.name, []).append(fn)
                fn.makes = node.name in ("__init__", "__post_init__", "__new__")
                if marks & {"property", "functools.cached_property", "cached_property"}:
                    scope.properties.add(node.name)
                if "staticmethod" not in marks and params:
                    inner.me = params.pop(0).arg
                    inner.bound.add(inner.me)
        defaults = [None] * (len(params) - len(a.defaults)) + list(a.defaults)
        for index, (p, default) in enumerate(zip(params, defaults[-len(params):], strict=False)):
            fn.params[id(inner), p.arg] = index, p.arg, (), default
        for p, default in zip(a.kwonlyargs, a.kw_defaults, strict=True):
            fn.params[id(inner), p.arg] = -1, p.arg, (), default
        inner.bound.update(name for _s, name in fn.params)
        inner.bound.update(p.arg for p in (a.vararg, a.kwarg) if p is not None)
        if isinstance(node, ast.Lambda):
            self.visit(node.body, inner, fn.root)
            fn.returns.append(node.body)
            self.functions[id(node)] = [fn]
        else:
            self.visit_all(node.body, inner, fn.root)

    def _visit_class(self, node: ast.ClassDef, scope: _Scope, block: Block) -> None:
        scope.bound.add(node.name)
        inner = _Scope(outer=scope, fn=scope.fn, is_class=True, bases=node.bases)
        self.classes[id(scope), node.name] = inner
        self.visit_all([*node.decorator_list, *node.bases], scope, block)
        self.visit_all(node.body, inner, block)

    def _visit_assign(self, node: Any, scope: _Scope, block: Block) -> None:
        self.visit(node.value, scope, block)
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        for target in targets:
            if node.value is None:
                if isinstance(target, ast.Name):
                    scope.bound.add(target.id)
                continue
            if isinstance(node.value, ast.Lambda) and isinstance(target, ast.Name):
                self.functions.setdefault((id(scope), target.id), []).extend(
                    self.functions[id(node.value)])
            self.write(target, node.value, (), not isinstance(node, ast.AugAssign), scope, block)

    def _visit_comprehension(self, node: Any, scope: _Scope, block: Block) -> None:
        inner = _Scope(outer=scope, fn=scope.fn)
        for k, part in enumerate(node.generators):
            self.visit(part.iter, inner if k else scope, block)
            self.write(part.target, part.iter, (ITER,), True, inner, block)
            self.visit_all(part.ifs, inner, block)
        for part in (node.key, node.value) if isinstance(node, ast.DictComp) else (node.elt,):
            self.visit(part, inner, block)

    def write(self, target: ast.AST, value: Any, path: Path, sets: bool, scope: _Scope,
              block: Block, fields: Path = ()) -> None:
        if isinstance(target, ast.Starred):
            self.write(target.value, value, path, sets, scope, block, fields)
        elif isinstance(target, (ast.Tuple, ast.List)):
            starred = False
            for k, part in enumerate(target.elts):
                starred = starred or isinstance(part, ast.Starred)
                self.write(part, value, (*path, EACH if starred else k), sets, scope, block, fields)
        else:
            if isinstance(target, ast.Name):
                if not fields and target.id not in scope.elsewhere:
                    scope.bound.add(target.id)
            elif id(target) not in self.place:
                self.visit(target, scope, block)
            self.writes.append((target, value, fields, path, sets, scope, block, self.now()))

    def _collected(self, call: ast.Call, scope: _Scope, block: Block) -> None:
        """``items.append(v)``, ``form.update(v)``, ``req.add_header("X", v)``."""
        func = call.func
        if not isinstance(func, ast.Attribute):
            return
        if func.attr in _COLLECTS:
            where = _COLLECTS[func.attr]
            for arg in call.args[-1:]:
                self.write(func.value, arg, (), False, scope, block, (where,) if where else ())
            if where is None:
                for k in call.keywords:
                    self.write(func.value, k.value, (), False, scope, block, (k.arg,) if k.arg
                               else ())
        elif func.attr in _NAMES_FIELD and len(call.args) == 2:
            self.write(func.value, call.args[1], (), False, scope, block,
                       (_written(call.args[0]) or EACH,))

    # --- names ------------------------------------------------------------------------------------
    def _scope_of(self, name: str, scope: _Scope) -> _Scope | None:
        at: _Scope | None = scope
        while at is not None:
            self.spend()
            if name in at.bound and (at is scope or not at.is_class):
                return at
            if name in at.elsewhere:
                outer = at.outer
                while outer is not None and (outer.is_class or name not in outer.bound):
                    outer = outer.outer
                return outer or self.module
            at = at.outer
        return None

    def _class_of(self, node: ast.AST, scope: _Scope) -> _Scope | None:
        """The class ``self``, ``super()`` or a class's own name stands for."""
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and (
                node.func.id == "super"):
            at: _Scope | None = scope
            while at is not None and at.me is None:
                at = at.outer
            return at.outer if at is not None else None
        if isinstance(node, ast.Call):  # `Client(...).send(x)`
            return self._class_of(node.func, scope) if isinstance(node.func, ast.Name) else None
        if not isinstance(node, ast.Name):
            return None
        home = self._scope_of(node.id, scope)
        if home is None:
            return None
        if home.me == node.id:
            return home.outer
        cls = self.classes.get((id(home), node.id))
        made = self.events.get((id(home), node.id), []) if cls is None else []
        if len(made) == 1 and isinstance(made[0].value, ast.Call) and not (
                made[0].fields or made[0].path) and isinstance(made[0].value.func, ast.Name):
            name = made[0].value.func.id
            home = self._scope_of(name, self.place[id(made[0].value)][1])
            return self.classes.get((id(home), name))
        return cls

    def _lineage(self, cls: _Scope) -> list[_Scope]:
        out, todo = [], [cls]
        while todo and len(out) < 8:
            self.spend()
            at = todo.pop(0)
            if at in out:
                continue
            out.append(at)
            todo += [b for n in at.bases if (b := self._class_of(n, at.outer or self.module))]
        return out

    def _member(self, cls: _Scope, name: str) -> Any:
        for c in self._lineage(cls):
            if (id(c), name) in self.events:
                return id(c), name
        return id(cls), name

    def _methods(self, cls: _Scope, name: str) -> list[Function]:
        for c in self._lineage(cls):
            if name in c.methods:
                return c.methods[name][:_MAX_SAME_NAME]
        return []

    def _write(self, target: ast.AST, value: Any, fields: Path, path: Path, sets: bool,
               scope: _Scope, block: Block, at: int) -> None:
        while True:
            if isinstance(target, ast.Attribute):
                cls = self._class_of(target.value, scope)
                if cls is not None:
                    key: Any = id(cls), target.attr
                    break
                fields, target = (target.attr, *fields), target.value
            elif isinstance(target, ast.Subscript):
                name = _index(target.slice)
                sets = sets and name is not None
                fields, target = (EACH if name is None else name, *fields), target.value
            elif isinstance(target, ast.Name):
                home = self._scope_of(target.id, scope)
                key = id(home or self.module), target.id
                break
            else:
                return
        self.events.setdefault(key, []).append(
            Event(at, value, scope.fn, block, fields, path, sets))

    # --- calls ------------------------------------------------------------------------------------
    def _own(self, call: ast.Call, scope: _Scope) -> list[Function]:
        func = call.func
        if isinstance(func, ast.Name):
            home = self._scope_of(func.id, scope)
            return self.functions.get((id(home), func.id), [])[:_MAX_SAME_NAME] if home else []
        if isinstance(func, ast.Attribute):
            cls = self._class_of(func.value, scope)
            if cls is not None:
                return self._methods(cls, func.attr)
            named_so = self.methods.get(func.attr, [])
            if len(named_so) == 1 and func.attr not in _EVERYDAY and not self.is_send(
                    call, self.dotted(func) or ""):
                self.guessed.add(id(call))
                return named_so
        return []

    def _args(self, call: ast.Call) -> Args:
        known = self.args.get(id(call))
        if known is None:
            given: list[Any] = []
            for arg in call.args:
                if isinstance(arg, ast.Starred):
                    break
                given.append(arg)
            known = self.args[id(call)] = Args(
                given, {k.arg: k.value for k in call.keywords if k.arg},
                len(given) == len(call.args) and all(k.arg for k in call.keywords),
                id(call) not in self.guessed)
        return known

    def _read_calls(self) -> None:
        budget = self.left
        self.left = 1 << 60  # one look at each call: the walk itself is not what grows
        for call in self.calls:
            _at, scope, _block = self.place[id(call)]
            func = call.func
            own = self._own(call, scope)
            if not own and isinstance(func, ast.Name):  # `Client(url, secret)`
                cls = self._class_of(func, scope)
                own = self._methods(cls, "__init__") if cls is not None else []
            for fn in own:
                fn.sites.append((self._args(call), scope.fn))
            if not isinstance(func, (ast.Name, ast.Attribute)):
                continue
            if isinstance(func, ast.Attribute) and func.attr == "connect" and call.args:
                node = self.node(func.value)  # `s.connect(("host", 80))`
                if node.kind == "var":
                    self.opened.setdefault(node.value, []).append(
                        (self._socket_host(call.args[0]), scope.fn))
            if self.is_send(call, self.dotted(func) or ""):
                self.requests.append(Request(
                    (call.lineno, call.end_lineno or call.lineno), scope.fn,
                    [*call.args[:2], *(k.value for k in call.keywords if k.arg in _ADDRESS_ARGS)],
                    [*call.args, *(k.value for k in call.keywords)],
                    channel=func.value if isinstance(func, ast.Attribute) else None))
        self.left = budget

    @staticmethod
    def _socket_host(arg: ast.expr) -> Any:
        if isinstance(arg, ast.Tuple):
            return arg.elts[0] if arg.elts else arg
        return Node("or", [Node("get", [arg], 0), arg])

    # --- expressions ------------------------------------------------------------------------------
    def node(self, ref: Any) -> Node:
        if isinstance(ref, Node):
            if ref.kind == "get" and not isinstance(ref.parts[0], Node):
                ref.parts[0] = self.node(ref.parts[0])
            elif ref.kind == "or":
                ref.parts = [self.node(p) for p in ref.parts]
            return ref
        known = self.made.get(id(ref))
        if known is None:
            self.spend()
            known = self.made[id(ref)] = self._node(ref) or OTHER
        return known

    def _all(self, refs: list[Any]) -> list[Node]:
        return [self.node(r) for r in refs]

    def _same(self, *refs: Any) -> Node:
        return self.node(refs[0]) if len(refs) == 1 else Node("same", self._all(list(refs)))

    def _node(self, e: Any) -> Node | None:
        if isinstance(e, ast.Constant):
            if isinstance(e.value, str):
                return Node("text", value=e.value)
            if isinstance(e.value, bytes):
                return Node("text", value=e.value.decode("latin-1"))
            return Node("none")
        if isinstance(e, ast.Name):
            if self.dotted(e) == "os.environ":
                return Node("env")
            at, scope, block = self.place[id(e)]
            home = self._scope_of(e.id, scope)
            return Node("var", value=(id(home), e.id), at=at, fn=scope.fn, block=block) if (
                home is not None) else None
        if isinstance(e, ast.Attribute):
            return self._attribute(e)
        if isinstance(e, ast.Subscript):
            return self._subscript(e)
        if isinstance(e, ast.Call):
            return self._call(e)
        if isinstance(e, (ast.Await, ast.NamedExpr, ast.FormattedValue, ast.YieldFrom)):
            return self.node(e.value)
        if isinstance(e, ast.Dict):
            return Node("obj", [(None if k is None else self._name(k), self.node(v))
                                for k, v in zip(e.keys, e.values, strict=True)])
        if isinstance(e, (ast.List, ast.Tuple, ast.Set)):
            return Node("list", [Node("spread", [self.node(p.value)]) if isinstance(p, ast.Starred)
                                 else self.node(p) for p in e.elts])
        if isinstance(e, ast.DictComp):
            return Node("obj", [(self._name(e.key), self.node(e.value))])
        if isinstance(e, _COMPREHENSIONS):
            return Node("all", [self.node(e.elt)])
        if isinstance(e, ast.JoinedStr):
            return Node("join", self._all(e.values))
        if isinstance(e, ast.BinOp):
            return self._operation(e)
        if isinstance(e, ast.BoolOp):
            return self.node(e.values[-1]) if isinstance(e.op, ast.And) else Node(
                "or", self._all(e.values))
        if isinstance(e, ast.IfExp):
            return Node("alt", self._all([e.body, e.orelse]))
        return None

    def _name(self, key: ast.expr) -> Any:
        name = _index(key)
        return self.node(key) if name is None else name

    def _operation(self, e: ast.BinOp) -> Node:
        if isinstance(e.op, ast.BitOr):  # `{**a} | b`
            return Node("obj", [(None, self.node(e.left)), (None, self.node(e.right))])
        if isinstance(e.op, ast.Div):
            return Node("join", [self.node(e.left), _SLASH, self.node(e.right)])
        parts: list[ast.expr] = []
        at: ast.expr = e
        while isinstance(at, ast.BinOp) and type(at.op) is type(e.op):
            parts.append(at.right)
            at = at.left
        return Node("join", self._all([at, *reversed(parts)]))

    def _attribute(self, e: ast.Attribute) -> Node | None:
        if self.dotted(e) == "os.environ":
            return Node("env")
        at, scope, block = self.place[id(e)]
        cls = self._class_of(e.value, scope)
        if cls is None:
            return Node("get", [self.node(e.value)], e.attr)
        key = self._member(cls, e.attr)
        if key not in self.events and any(e.attr in c.properties for c in self._lineage(cls)):
            return Node("own", [Args([])], self._methods(cls, e.attr))
        return Node("var", value=key, at=at, fn=scope.fn, block=block)

    def _subscript(self, e: ast.Subscript) -> Node:
        if isinstance(e.slice, ast.Slice):
            whole = e.slice.lower is None and e.slice.upper is None
            return self.node(e.value) if whole else Node("part", [self.node(e.value)])
        return self._field(e.value, e.slice)

    def _field(self, holder: ast.expr, name: ast.expr) -> Node:
        written = _written(name)
        if written is not None and named(written) != NOTHING:
            return Node("named", value=named(written))
        index = _index(name)
        return Node("get", [self.node(holder)], self.node(name) if index is None else index)

    def _call(self, call: ast.Call) -> Node | None:
        func, args = call.func, call.args
        leaf = func.attr if isinstance(func, ast.Attribute) else ""
        name = self.dotted(func) or ""
        first = _written(args[0]) if args else None
        if first is not None and named(first) != NOTHING and _READS_NAMED.search(leaf or name):
            return Node("named", value=named(first))
        own = self._own(call, self.place[id(call)][1])
        if own:
            return Node("own", [self._args(call)], own)
        read = self._key_file(call, name)
        if read is not None:
            return read
        if name.rsplit(".", 1)[-1] == "Request" and "." in name:
            address = [*args[:2], *(k.value for k in call.keywords if k.arg == "url")]
            return Node("obj", [("url", self._same(*address)) if address else (None, OTHER), *(
                (f"\0{i}", self.node(a)) for i, a in enumerate(args)), *(
                (k.arg, self.node(k.value)) for k in call.keywords if k.arg != "url")])
        if self.is_send(call, name):
            return None  # what came back
        if _CONNECTS.search(name):
            refs = [*args[:2], *(k.value for k in call.keywords if k.arg in _ADDRESS_ARGS)]
            return Node("conn", [self._socket_host(r) for r in refs], True)
        return self._reads_env(call, name) or self._keeps(call, name, leaf) or Node(
            "made", self._all(args[:4]))

    def _reads_env(self, call: ast.Call, name: str) -> Node | None:
        args = call.args
        if name == "getattr" and len(args) > 1 or (
                name == "os.getenv" or isinstance(call.func, ast.Attribute)
                and call.func.attr in ("get", "pop", "__getitem__")) and args:
            if name == "getattr":
                holder, args = args[0], args[1:]
                found = self._field(holder, args[0])
            elif name == "os.getenv":
                index = _index(args[0])
                found = Node("get", [Node("env")], self.node(args[0]) if index is None else index)
            else:
                assert isinstance(call.func, ast.Attribute)  # nosec B101
                found = self._field(call.func.value, args[0])
            default = [*args[1:2], *(k.value for k in call.keywords if k.arg == "default")]
            return Node("or", [found, *self._all(default)]) if default else found
        return None

    def _key_file(self, call: ast.Call, name: str) -> Node | None:
        """A file opened to be read: what it holds depends on its path."""
        args = call.args
        if name in _OPENERS:
            first: ast.expr | None = args[0] if args else None
            mode = args[1] if len(args) > 1 else next(
                (k.value for k in call.keywords if k.arg == "mode"), None)
        elif isinstance(call.func, ast.Attribute) and call.func.attr in _FILE_READS:
            first, mode = call.func.value, args[0] if args else None
        else:
            return None
        if first is None or set("wax") & set(_written(mode) or ""):
            return OTHER
        return Node("file", [self.node(first)])

    def _keeps(self, call: ast.Call, name: str, leaf: str) -> Node | None:
        args = call.args
        base, _, last = name.rpartition(".")
        if last in _JOINS_PATH and (base.startswith(("os", "pathlib", "ntpath", "posixpath"))) or (
                leaf == "joinpath"):
            parts = [*([call.func.value] if leaf == "joinpath" else []), *args]  # type: ignore[attr-defined]
            nodes = [n for p in self._all(parts) for n in (_SLASH, p)]
            return Node("join", nodes[1:])
        if last in _KEEPS_PATH and args:
            return self.node(args[0])
        if name == "dict" and call.keywords:
            return Node("obj", [*((None, n) for n in self._all(args)), *(
                (k.arg, self.node(k.value)) for k in call.keywords)])
        if name in _KEEPS_BUILTINS or name.split(".")[0] in _KEEPS_MODULES or last == "URL":
            given = args[:2] if name.startswith("urllib") else args[:1]
            return self._same(*given) if given else (
                self._same(*(k.value for k in call.keywords)) if call.keywords else None)
        if name in ("zip", "map", "filter") and args:
            return Node("about", self._all(args))
        if name == "enumerate" and args:
            return Node("entries", self._all(args[:1]))
        if name == "next" and args:
            return Node("get", [self.node(args[0])], EACH)
        if not isinstance(call.func, ast.Attribute):
            return None
        holder = call.func.value
        if leaf in ("items", "values"):
            return Node("entries" if leaf == "items" else "values", [self.node(holder)])
        if leaf == "replace" and len(args) > 1:
            return Node("swap", self._all([holder, *args[:2]]))
        if leaf in ("split", "rsplit", "partition", "rpartition"):
            return Node("join", [self.node(holder), OTHER])
        if leaf in ("join", "format", "format_map"):
            return Node("join", self._all([holder, *args, *(k.value for k in call.keywords)]))
        return self.node(holder) if leaf in _KEEPS_METHODS else None


def _index(node: ast.AST) -> str | int | None:
    """A field's name or an element's number, when it is written out."""
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        inner = _index(node.operand)
        return -inner if isinstance(inner, int) else None
    if isinstance(node, ast.Constant) and type(node.value) in (str, int):
        return node.value  # type: ignore[return-value]
    return None
