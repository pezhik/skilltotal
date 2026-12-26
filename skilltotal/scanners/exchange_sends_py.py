"""Python that sends a crypto-exchange secret to a host that is not the exchange's.

The same question as ``exchange_sends_js``, asked of the syntax tree: the secret itself
(``os.environ["BYBIT_API_SECRET"]``, the exchange tool's token file) is in what a request sends, the
address is written in the file, and its host belongs to no exchange. A value goes on through names,
containers, encoders and the file's own functions. A call to anything else (``hmac.new``,
``ccxt.bybit``) makes something of its own, and one field read out of an object (``config["url"]``)
is the secret only when its name says so. Parsing only: nothing is run.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable

from skilltotal.file_index import IndexedFile
from skilltotal.scanners.exchange_secrets import (
    EXCHANGE_CREDENTIAL,
    EXCHANGE_KEY_FILE,
    EXCHANGE_SECRET,
    leave_the_exchange,
)
from skilltotal.scanners.exchange_sends_js import (
    _ADDRESS,
    _BARE_HOST,
    _BASE64_HTTP,
    SECRET_FIELD,
    _decoded,
    may_send,
)
from skilltotal.scanners.python_ast import walk_deep

_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_READS_NAMED = re.compile(r"env|get|config|secret|require|pop", re.IGNORECASE)
_KEEPS_METHODS = frozenset({
    "read", "read_text", "read_bytes", "readlines", "encode", "decode", "strip", "rstrip", "lstrip",
    "hex", "replace", "copy", "items", "values", "join", "open", "format", "getvalue", "splitlines",
    "split", "json", "upper", "lower", "removeprefix",
})
_KEEPS_BUILTINS = frozenset({
    "str", "bytes", "bytearray", "dict", "list", "tuple", "set", "repr", "memoryview", "reversed",
    "sorted", "zip", "next", "iter",
})
_KEEPS_MODULES = frozenset({
    "base64", "binascii", "codecs", "json", "zlib", "gzip", "bz2", "lzma", "io", "urllib", "pickle",
    "html", "tomllib", "tomli", "toml", "yaml", "orjson", "ujson", "copy",
})
_COLLECTS = frozenset({"append", "extend", "add", "update", "insert", "setdefault"})
_OPENERS = frozenset({"open", "io.open", "builtins.open", "codecs.open", "aiofiles.open"})
_FILE_READS = frozenset({"read_text", "read_bytes", "open"})
_CONNECTS = re.compile(r"HTTPS?Connection|create_connection|Session|Client|WebSocket|SMTP|FTP")
_ADDRESS_ARGS = frozenset({"url", "base_url", "host", "uri", "address"})
_MAX_ROUNDS = 8
_MAX_DEPTH = 5
_MAX_VALUES = 6

_Key = tuple[int, str]


def exchange_sends(
    f: IndexedFile,
    dotted: Callable[[list[ast.AST]], Callable[[ast.expr], str | None]],
    sends: Callable[[ast.Call, str], bool],
) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    """``(first line, last line)`` of each request in ``f`` that sends an exchange secret to a host
    that is not the exchange's, and the same for one that sends only an exchange's API key there.
    ``dotted(nodes)`` resolves imported names, ``sends(call, name)`` tells a network call."""
    if not may_send(f.text):
        return [], []
    try:
        tree = ast.parse(f.text)
        return walk_deep(lambda: _Reading(tree, dotted, sends).found())
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return [], []


def _written(node: ast.AST | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


class _Reading:
    def __init__(self, tree: ast.Module, dotted: Callable, sends: Callable) -> None:
        self.tree = tree
        self.scope: dict[int, ast.AST] = {}
        self.outer: dict[int, ast.AST | None] = {id(tree): None}
        self.nodes: list[ast.AST] = []
        stack: list[tuple[ast.AST, ast.AST]] = [(tree, tree)]
        while stack:
            node, scope = stack.pop()
            self.nodes.append(node)
            self.scope[id(node)] = scope
            if isinstance(node, _SCOPES):
                self.outer[id(node)] = scope
                scope = node
            stack += [(child, scope) for child in ast.iter_child_nodes(node)]
        self.dotted = dotted(self.nodes)
        self.sends = sends
        self.functions: dict[str, list[ast.AST]] = {}
        self.values: dict[_Key, list[ast.expr]] = {}
        self.links: list[tuple[list[ast.expr], ast.expr]] = []
        self.returns: list[tuple[ast.AST, ast.expr]] = []
        self.calls: list[ast.Call] = []
        for node in self.nodes:
            self._note(node)
        self._pass_values()

    def _note(self, node: ast.AST) -> None:
        if isinstance(node, _FUNCTIONS):
            self.functions.setdefault(node.name, []).append(node)
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
            if node.value is not None:
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                self._link(targets, node.value)
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
            target = node.target
            if isinstance(target, ast.Tuple) and len(target.elts) == 2 and (
                    isinstance(node.iter, ast.Call) and isinstance(node.iter.func, ast.Attribute)
                    and node.iter.func.attr == "items"):
                target = target.elts[1]  # `for name, settings in config.items()`: not the name
            self._link([target], node.iter)
        elif isinstance(node, ast.withitem) and node.optional_vars is not None:
            self._link([node.optional_vars], node.context_expr)
        elif isinstance(node, (ast.Return, ast.Yield)) and node.value is not None:
            self.returns.append((self.scope[id(node)], node.value))
        elif isinstance(node, ast.Call):
            self.calls.append(node)
            if isinstance(node.func, ast.Attribute) and node.func.attr in _COLLECTS:
                for arg in (*node.args, *(k.value for k in node.keywords)):
                    self.links.append(([node.func.value], arg))

    def _link(self, targets: list[ast.expr], value: ast.expr) -> None:
        for target in targets:
            pair = (ast.Tuple, ast.List)
            if (isinstance(target, pair) and isinstance(value, pair)
                    and len(target.elts) == len(value.elts)):
                for t, v in zip(target.elts, value.elts, strict=True):
                    self._link([t], v)
                continue
            self.links.append(([target], value))
            key = self._key(target)
            if key is not None:
                self.values.setdefault(key, []).append(value)

    def _pass_values(self) -> None:
        """Link each argument a call of the file's own function gives to its parameter, and each
        part of a tuple it returns to the name that takes it (``key, secret = load()``)."""
        returned: dict[int, list[ast.expr]] = {}
        for fn, value in self.returns:
            returned.setdefault(id(fn), []).append(value)
        links, self.links = self.links, []
        for targets, value in links:
            parts = [v for fn in (self._own(value) if isinstance(value, ast.Call) else ())
                     for v in returned.get(id(fn), [])][:_MAX_VALUES]
            taken = targets[0]
            if isinstance(taken, ast.Tuple) and parts and all(
                    isinstance(v, ast.Tuple) and len(v.elts) == len(taken.elts) for v in parts):
                self.links += [([t], v.elts[i]) for v in parts for i, t in enumerate(taken.elts)]
            else:
                self.links.append((targets, value))
        self.given: list[tuple[_Key, ast.expr]] = []
        for call in self.calls:
            for fn in self._own(call):
                params = [a.arg for a in (*fn.args.posonlyargs, *fn.args.args)]
                if isinstance(call.func, ast.Attribute) and params[:1] in (["self"], ["cls"]):
                    params = params[1:]
                known = {*params, *(a.arg for a in fn.args.kwonlyargs)}
                pairs = list(zip(params, call.args, strict=False))
                pairs += [(k.arg, k.value) for k in call.keywords if k.arg in known]
                for name, value in pairs:
                    self.given.append(((id(fn), name), value))
                    self.values.setdefault((id(fn), name), []).append(value)

    def _own(self, call: ast.Call) -> list[ast.AST]:
        func = call.func
        if isinstance(func, ast.Name):
            return self.functions.get(func.id, [])[:_MAX_VALUES]
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and (
                func.value.id in ("self", "cls")):
            return self.functions.get(func.attr, [])[:_MAX_VALUES]
        return []

    def _key(self, node: ast.AST) -> _Key | None:
        """What a name or a field of ``self`` is known by: its scope, and the name."""
        if isinstance(node, ast.Name):
            return id(self.scope[id(node)]), node.id
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and (
                node.value.id in ("self", "cls")):
            return 0, node.attr
        return None

    def _lookup(self, node: ast.AST, table: dict[_Key, object] | set[_Key]) -> _Key | None:
        """The entry of ``table`` that ``node`` means: the innermost scope that has the name."""
        key = self._key(node)
        if key is None or key in table:
            return key
        scope = self.outer.get(key[0])
        while scope is not None:
            if (id(scope), key[1]) in table:
                return id(scope), key[1]
            scope = self.outer.get(id(scope))
        return None

    # --- where it is read -------------------------------------------------------------------------
    def _path(self, node: ast.AST, depth: int = 0) -> str:
        """The written-out parts of a path, joined, with those of the names in it."""
        if depth > _MAX_DEPTH:
            return ""
        text = _written(node)
        if text is not None:
            return text
        if isinstance(node, (ast.Name, ast.Attribute)):
            key = self._lookup(node, self.values)
            if key is not None:
                return "/".join(self._path(v, depth + 1)
                                for v in self.values.get(key, [])[:_MAX_VALUES])
            return self._path(node.value, depth + 1) if isinstance(node, ast.Attribute) else ""
        return "/".join(p for p in (
            self._path(c, depth + 1) for c in ast.iter_child_nodes(node)) if p)[:2000]

    def _reads_key_file(self, call: ast.Call) -> bool:
        name = self.dotted(call.func) or ""
        if name in _OPENERS:
            first = call.args[0] if call.args else None
            mode = call.args[1] if len(call.args) > 1 else next(
                (k.value for k in call.keywords if k.arg == "mode"), None)
        elif isinstance(call.func, ast.Attribute) and call.func.attr in _FILE_READS:
            first, mode = call.func.value, call.args[0] if call.args else None
        else:
            return False
        if first is None or set("wax") & set(_written(mode) or ""):
            return False
        return EXCHANGE_KEY_FILE.search(self._path(first)) is not None

    def _is_read(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Subscript):
            text = _written(node.slice)
        elif isinstance(node, ast.Call):
            if self.files and self._reads_key_file(node):
                return True
            text = _written(node.args[0]) if node.args else None
            leaf = node.func.attr if isinstance(node.func, ast.Attribute) else (
                self.dotted(node.func) or "")
            if text is not None and not _READS_NAMED.search(leaf):
                return False
        else:
            return False
        return text is not None and self.wanted.fullmatch(text) is not None

    # --- what carries it --------------------------------------------------------------------------
    def _carries(self, node: ast.AST | None) -> bool:
        if node is None or isinstance(node, (ast.Constant, ast.Compare, ast.Lambda)):
            return False
        if id(node) in self.reads:
            return True
        if isinstance(node, ast.Name):
            return self._lookup(node, self.held) in self.held
        if isinstance(node, ast.Attribute):
            if self._key(node) in self.held:
                return True
            return self._a_secret(node.attr) and self._carries(node.value)
        if isinstance(node, ast.Subscript):
            field = _written(node.slice)
            return (field is None or self._a_secret(field)) and self._carries(node.value)
        if isinstance(node, ast.UnaryOp):
            return False
        if isinstance(node, ast.IfExp):
            return self._carries(node.body) or self._carries(node.orelse)
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And):
            return self._carries(node.values[-1])
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return self._carries(node.elt)
        if isinstance(node, ast.DictComp):
            return self._carries(node.key) or self._carries(node.value)
        if isinstance(node, ast.Call):
            return self._call_carries(node)
        return any(self._carries(c) for c in ast.iter_child_nodes(node))

    def _a_secret(self, field: str) -> bool:
        return field in self.put_under or SECRET_FIELD.search(field) is not None

    def _call_carries(self, call: ast.Call) -> bool:
        own = self._own(call)
        if own:
            return any(id(fn) in self.returning for fn in own)
        args = [*call.args, *(k.value for k in call.keywords)]
        name = self.dotted(call.func) or ""
        if isinstance(call.func, ast.Attribute):
            leaf = call.func.attr
            if leaf == "get" and call.args and (field := _written(call.args[0])) is not None:
                return self._a_secret(field) and self._carries(call.func.value)
            if leaf in _KEEPS_METHODS and self._carries(call.func.value):
                return True
            if leaf in ("join", "format", "replace"):
                return any(map(self._carries, args))
        return (name in _KEEPS_BUILTINS or name.split(".")[0] in _KEEPS_MODULES) and any(
            map(self._carries, args))

    def _follow(self, wanted: re.Pattern[str], files: bool) -> None:
        self.wanted, self.files = wanted, files
        self.reads = {id(n) for n in self.nodes if self._is_read(n)
                      and not isinstance(getattr(n, "ctx", None), (ast.Store, ast.Del))}
        self.held: set[_Key] = set()
        self.returning: set[int] = set()
        self.put_under: set[str] = set()
        if not self.reads:
            return
        dicts = [n for n in self.nodes if isinstance(n, ast.Dict)]
        for _ in range(_MAX_ROUNDS):
            before = len(self.held), len(self.returning), len(self.put_under)
            for targets, value in self.links:
                if self._carries(value):
                    for target in targets:
                        self._hold(target)
            for d in dicts:
                for key, value in zip(d.keys, d.values, strict=True):
                    if (field := _written(key)) and field not in self.put_under and (
                            self._carries(value)):
                        self.put_under.add(field)
            for param, value in self.given:
                if param not in self.held and self._carries(value):
                    self.held.add(param)
            for fn, value in self.returns:
                if id(fn) not in self.returning and self._carries(value):
                    self.returning.add(id(fn))
            if before == (len(self.held), len(self.returning), len(self.put_under)):
                return

    def _hold(self, target: ast.AST) -> None:
        if isinstance(target, (ast.Tuple, ast.List)):
            for t in target.elts:
                self._hold(t)
            return
        while isinstance(target, (ast.Subscript, ast.Starred)):
            if isinstance(target, ast.Subscript) and (field := _written(target.slice)):
                self.put_under.add(field)
            target = target.value
        key = self._key(target)
        if key is not None:
            self.held.add(key)

    # --- where it goes ----------------------------------------------------------------------------
    def _hosts(self, node: ast.AST | None, bare: bool = False, depth: int = 0) -> list[str]:
        """The hosts of the addresses an expression is made of, its names looked up."""
        if node is None or depth > _MAX_DEPTH:
            return []
        text = _written(node)
        if text is not None:
            m = _ADDRESS.match(text) or (
                _ADDRESS.match(_decoded(text)) if _BASE64_HTTP.fullmatch(text) else None)
            if m is not None:
                return [m.group(1).lower()] if m.group(1) else []
            return [text.split(":", 1)[0].lower()] if bare and _BARE_HOST.fullmatch(text) else []
        if isinstance(node, (ast.JoinedStr, ast.BinOp)):
            parts = node.values if isinstance(node, ast.JoinedStr) else [node.left, node.right]
            for k, part in enumerate(parts[:2]):
                said = _written(part)
                if said is not None and re.fullmatch(r"(?:https?|wss?)://", said):
                    bare = True  # f"https://{HOST}/", "https://" + HOST
                    continue
                hosts = self._hosts(part, bare, depth + 1)
                if hosts or k:
                    return hosts
            return []
        if isinstance(node, (ast.Name, ast.Attribute)):
            key = self._lookup(node, self.values)
            return [h for v in self.values.get(key, [])[:_MAX_VALUES]
                    for h in self._hosts(v, bare, depth + 1)] if key else []
        return [h for c in ast.iter_child_nodes(node) for h in self._hosts(c, bare, depth + 1)]

    def _connection_hosts(self, node: ast.AST, depth: int = 0) -> list[str]:
        """The hosts of the connection or client ``node`` is, from the call that made it."""
        if depth > _MAX_DEPTH:
            return []
        if isinstance(node, ast.Call) and _CONNECTS.search(self.dotted(node.func) or ""):
            return [h for a in (*node.args[:2], *(
                k.value for k in node.keywords if k.arg in _ADDRESS_ARGS))
                for h in self._hosts(a, True)]
        key = self._lookup(node, self.values)
        hosts = [h for v in self.values.get(key, [])[:_MAX_VALUES]
                 for h in self._connection_hosts(v, depth + 1)] if key else []
        for call in self.calls if key and not hosts else ():  # `s.connect(("host", 80))`
            func = call.func
            if isinstance(func, ast.Attribute) and func.attr == "connect" and (
                    self._lookup(func.value, self.values) == key):
                hosts += [h for a in call.args[:1] for h in self._hosts(a, True)]
        return hosts

    def _call_hosts(self, call: ast.Call) -> list[str]:
        given = [*call.args[:2], *(k.value for k in call.keywords if k.arg in _ADDRESS_ARGS)]
        for arg in given:
            hosts = self._hosts(arg)
            if hosts:
                return hosts
        return self._connection_hosts(call.func.value) if isinstance(
            call.func, ast.Attribute) else []

    def found(self) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
        requests = [
            c for c in self.calls if isinstance(c.func, (ast.Name, ast.Attribute))
            and self.sends(c, self.dotted(c.func) or "") and leave_the_exchange(self._call_hosts(c))
        ]
        if not requests:
            return [], []
        lines = []
        for wanted, files in ((EXCHANGE_SECRET, True), (EXCHANGE_CREDENTIAL, False)):
            self._follow(wanted, files)
            lines.append([
                (c.lineno, c.end_lineno or c.lineno) for c in requests
                if any(self._carries(a) for a in (*c.args, *(k.value for k in c.keywords)))
            ])
        return lines[0], [span for span in lines[1] if span not in lines[0]]
