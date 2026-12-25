"""Where a name in one Python file gets its value: scopes, the order of assignments, and calls.

``Names`` reads a parsed file once. ``values(name)`` gives the assignments that can reach one use of
a name: the last one before it, an earlier one when the last stands in a branch that may not run,
and one further down the same loop. A parameter leads to the arguments of the calls in the file, a
call to what the function returns. Two functions that use the same word have two variables, and a
name given something else no longer holds what it held.

A value looked up in a collection the code holds (``if cmd in ALLOWED:``) or compared with a fixed
text is one of the author's own, so what it was before the check does not reach past it.

All the work on a file comes out of one budget; when it runs out, ``TooMuchWork`` is raised and the
caller keeps what it has found. Parsing only: nothing is run.
"""

from __future__ import annotations

import ast
import bisect
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field

MAX_CHARS = 400_000
_MAX_WORK = 250_000
_MAX_NODES = 80_000  # some 300 KB of ordinary code
_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)
_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
_LEAVES = (ast.Return, ast.Raise, ast.Continue, ast.Break)
_END = (1 << 40, 0)
Function = ast.FunctionDef | ast.AsyncFunctionDef
# Modules read under their usual name whatever the file calls them (``import subprocess as sp``).
_MODULES = frozenset({"subprocess", "os", "shlex", "requests", "httpx", "urllib.request"})


class TooMuchWork(Exception):
    """The budget of a file ran out: no program written by hand needs that much."""


def parse(text: str) -> ast.Module | None:
    """``text`` parsed, with the modules of ``_MODULES`` under their usual names."""
    if len(text) > MAX_CHARS:
        return None
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    usual: dict[str, str] = {}
    for count, node in enumerate(ast.walk(tree)):
        if count > _MAX_NODES:
            return None
        if isinstance(node, ast.Import):
            usual.update({a.asname: a.name for a in node.names if a.asname and a.name in _MODULES})
        elif isinstance(node, ast.ImportFrom) and node.module in _MODULES:
            usual.update({a.asname: a.name for a in node.names if a.asname})
    if usual:
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and node.id in usual:
                node.id = usual[node.id]
            elif isinstance(node, ast.arg) and node.arg in usual:
                node.arg = usual[node.arg]
    return tree


def leaf(func: ast.AST | None) -> str:
    """``get`` of ``requests.get``, ``get`` of ``get``."""
    if isinstance(func, ast.Attribute):
        return func.attr
    return func.id if isinstance(func, ast.Name) else ""


def owner(func: ast.AST) -> str:
    """The name a method is called on: ``requests`` of ``requests.get``, ``request`` of
    ``urllib.request.urlopen``, '' for a plain name."""
    return leaf(func.value) if isinstance(func, ast.Attribute) else ""


def parameters(func: Function) -> list[str]:
    names = [a.arg for a in (*func.args.posonlyargs, *func.args.args)]
    return names[1:] if names[:1] in (["self"], ["cls"]) else names


def started(call: ast.Call) -> tuple[ast.expr, list[ast.expr], list[ast.keyword]]:
    """The function ``call`` starts and its arguments, also through a thread or a pool:
    ``Thread(target=watch, args=(root,))``, ``pool.submit(watch, root)``."""
    target = next((k.value for k in call.keywords if k.arg == "target"), None)
    if target is not None:
        args = next((k.value for k in call.keywords if k.arg == "args"), None)
        return target, args.elts if isinstance(args, (ast.Tuple, ast.List)) else [], []
    if leaf(call.func) == "submit" and call.args:
        return call.args[0], call.args[1:], call.keywords
    return call.func, call.args, call.keywords


@dataclass(eq=False)
class _Block:
    """Statements that may not run, or run more than once: a branch, a loop body, a handler."""

    parent: _Block | None
    stmt: ast.AST
    part: str
    depth: int


@dataclass(eq=False)
class Binding:
    """One value given to a name. ``value``: an expression; the ``ast.arg`` of a parameter; for an
    import, what is imported (``requests.get``); None for anything else."""

    at: tuple[int, int]
    block: _Block | None
    value: ast.expr | ast.arg | str | None


@dataclass(eq=False)
class Scope:
    node: ast.AST
    parent: Scope | None
    names: dict[str, list[Binding]] = field(default_factory=dict)
    functions: dict[str, Function] = field(default_factory=dict)
    classes: dict[str, Scope] = field(default_factory=dict)
    outer: set[str] = field(default_factory=set)  # `global` and `nonlocal` names
    # What is put into the object a name holds: `data["host"] = gethostname()`.
    parts: dict[str, list[ast.expr]] = field(default_factory=dict)
    # `if cmd not in ALLOWED: return` and `assert cmd in ALLOWED`: the name, checked from there on.
    checks: dict[str, list[tuple[tuple[int, int], _Block | None]]] = field(default_factory=dict)


def _start(node: ast.AST) -> tuple[int, int]:
    return node.lineno, node.col_offset  # type: ignore[attr-defined]


def _stop(node: ast.AST) -> tuple[int, int]:
    return node.end_lineno, node.end_col_offset  # type: ignore[attr-defined]


_WHOLE_TEXT = frozenset({"strip", "lstrip", "rstrip", "lower", "upper", "casefold", "decode",
                         "encode"})


class Names:
    def __init__(self, tree: ast.Module, work: int = _MAX_WORK) -> None:
        self.left = work
        self.scope_of: dict[int, Scope] = {}
        self._block_of: dict[int, _Block | None] = {}
        self.calls: list[ast.Call] = []
        self.returned: dict[int, list[ast.expr]] = {}
        self.attributes: dict[tuple[int, str], list[ast.expr]] = {}
        self._ifs: list[tuple[ast.If | ast.Assert, Scope, _Block | None]] = []
        self.scopes: list[Scope] = []
        self._read(tree)
        for scope in self.scopes:
            for bindings in scope.names.values():
                bindings.sort(key=lambda b: b.at)
        self._methods = {name for s in self.scopes if isinstance(s.node, ast.ClassDef)
                         for name in s.functions}
        self._sites: dict[int, list[tuple[list[ast.expr], list[ast.keyword]]]] = {}
        for call in self.calls:
            target, args, keywords = started(call)
            func = self.function(target)
            if func is not None:
                self._sites.setdefault(id(func), []).append((args, keywords))
        for stmt, scope, block in self._ifs:
            self._note_checks(stmt, scope, block)
        for scope in self.scopes:
            for checks in scope.checks.values():
                checks.sort(key=lambda c: c[0])

    def spend(self, steps: int = 1) -> None:
        self.left -= steps
        if self.left < 0:
            raise TooMuchWork

    # --- reading the file ------------------------------------------------------------------------
    def _read(self, tree: ast.Module) -> None:
        module = Scope(tree, None)
        self.scopes.append(module)
        stack: list[tuple[ast.AST, Scope, _Block | None]] = [
            (n, module, None) for n in reversed(tree.body)]
        while stack:
            node, scope, block = stack.pop()
            self.scope_of[id(node)] = scope
            self._block_of[id(node)] = block
            following: list[tuple[ast.AST, Scope, _Block | None]] = []
            if isinstance(node, (*_FUNCS, ast.ClassDef, ast.Lambda)):
                inner = Scope(node, scope)
                self.scopes.append(inner)
                self._enter(node, scope, inner)
                body = node.body if isinstance(node.body, list) else [node.body]
                inside = {id(n) for n in body}
                following = [(n, inner, None) if id(n) in inside else (n, scope, block)
                             for n in ast.iter_child_nodes(node)]
            elif isinstance(node, _COMPREHENSIONS):
                inner = Scope(node, scope)
                self.scopes.append(inner)
                for gen in node.generators:
                    self._bind(gen.target, gen.iter, _start(node), inner, None)
                following = [(n, inner, block) for n in ast.iter_child_nodes(node)]
            elif isinstance(node, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.Match)):
                following = self._branches(node, scope, block)
            else:
                following = [(n, scope, block) for n in ast.iter_child_nodes(node)]
            self._note(node, scope, block)
            stack.extend(reversed(following))

    @staticmethod
    def _branches(
        node: ast.AST, scope: Scope, block: _Block | None
    ) -> list[tuple[ast.AST, Scope, _Block | None]]:
        out: list[tuple[ast.AST, Scope, _Block | None]] = []
        depth = block.depth + 1 if block is not None else 1
        for name, value in ast.iter_fields(node):
            if isinstance(value, ast.AST):
                out.append((value, scope, block))
            elif isinstance(value, list):
                # What a `try` or its `finally` does, it does whenever the code after it runs.
                plain = isinstance(node, ast.Try) and name in ("body", "finalbody")
                shared = None if plain else _Block(block, node, name, depth)
                for n in value:
                    if name in ("handlers", "cases"):
                        shared = _Block(block, n, name, depth)
                    out.append((n, scope, block if plain else shared))
        return out

    def _enter(self, node: ast.AST, scope: Scope, inner: Scope) -> None:
        if isinstance(node, ast.ClassDef):
            scope.classes[node.name] = inner
            return
        args = node.args  # type: ignore[attr-defined]
        for a in (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg):
            if a is not None:
                inner.names[a.arg] = [Binding((0, 0), None, a)]
        if isinstance(node, _FUNCS):
            scope.functions[node.name] = node

    def _note(self, node: ast.AST, scope: Scope, block: _Block | None) -> None:
        if isinstance(node, ast.Call):
            self.calls.append(node)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                self._bind(target, node.value, _stop(node), scope, block)
        elif isinstance(node, ast.AnnAssign):
            if node.value is not None:
                self._bind(node.target, node.value, _stop(node), scope, block)
        elif isinstance(node, ast.AugAssign):
            self._bind(node.target, None, _stop(node), scope, block)
        elif isinstance(node, ast.NamedExpr):
            self._bind(node.target, node.value, _stop(node), scope, block)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None:
                    self._bind(item.optional_vars, item.context_expr, _stop(item.optional_vars),
                               scope, block)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            self._bind(node.target, node.iter, _stop(node.iter), scope, block)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            self._note_import(node, scope, block)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            scope.outer.update(node.names)
        elif isinstance(node, ast.Return) and node.value is not None:
            around = self._function_scope(scope)
            self.returned.setdefault(id(around.node), []).append(node.value)
        elif isinstance(node, (ast.If, ast.Assert)):
            self._ifs.append((node, scope, block))

    def _note_import(
        self, node: ast.Import | ast.ImportFrom, scope: Scope, block: _Block | None
    ) -> None:
        for a in node.names:
            if isinstance(node, ast.Import):
                usual = a.name in _MODULES
                name = a.name if usual and a.asname else a.asname or a.name.partition(".")[0]
                what = a.name
            else:
                usual = node.module in _MODULES
                name = a.name if usual else a.asname or a.name
                what = f"{node.module or ''}.{a.name}"
            scope.names.setdefault(name, []).append(Binding(_stop(node), block, what))

    def _bind(
        self, target: ast.expr, value: ast.expr | None, at: tuple[int, int], scope: Scope,
        block: _Block | None,
    ) -> None:
        if isinstance(target, ast.Name):
            if target.id in scope.outer and scope.parent is not None:
                # Set for another function to read: one of the values it may have there.
                holder = scope.parent
                while holder.parent is not None and target.id not in holder.names:
                    holder = holder.parent
                away = _Block(None, scope.node, "global", 1)
                holder.names.setdefault(target.id, []).append(Binding(at, away, value))
            scope.names.setdefault(target.id, []).append(Binding(at, block, value))
        elif isinstance(target, (ast.Tuple, ast.List)):
            for part in target.elts:
                self._bind(part, None, at, scope, block)
        elif isinstance(target, ast.Starred):
            self._bind(target.value, None, at, scope, block)
        elif isinstance(target, (ast.Attribute, ast.Subscript)) and value is not None and (
                isinstance(target.value, ast.Name)):
            around = self._class_around(scope) if target.value.id in ("self", "cls") else None
            if around is not None and isinstance(target, ast.Attribute):
                self.attributes.setdefault((id(around.node), target.attr), []).append(value)
            else:
                scope.parts.setdefault(target.value.id, []).append(value)

    # --- scopes ----------------------------------------------------------------------------------
    def _function_scope(self, scope: Scope) -> Scope:
        while isinstance(scope.node, _COMPREHENSIONS) and scope.parent is not None:
            scope = scope.parent
        return scope

    @staticmethod
    def _class_around(scope: Scope | None) -> Scope | None:
        while scope is not None and not isinstance(scope.node, ast.ClassDef):
            scope = scope.parent
        return scope

    def around(self, node: ast.AST) -> Iterator[Scope]:
        """The scopes ``node`` stands in, innermost first."""
        scope: Scope | None = self.scope_of.get(id(node))
        while scope is not None:
            self.spend()
            yield scope
            scope = scope.parent

    def in_while(self, node: ast.AST) -> bool:
        """Whether ``node`` stands in the body of a ``while`` of its own function."""
        block = self._block_of.get(id(node))
        while block is not None:
            self.spend()
            if isinstance(block.stmt, ast.While) and block.part == "body":
                return True
            block = block.parent
        return False

    def _class(self, node: ast.expr, seen: int = 0) -> Scope | None:
        """The class of the file ``node`` is an object of: ``Agent()``, or a name given one."""
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            return next((s.classes[node.func.id] for s in self.around(node)
                         if node.func.id in s.classes), None)
        if isinstance(node, ast.Name) and seen < 3:
            for b in self.values(node):
                if isinstance(b.value, ast.expr) and (
                        found := self._class(b.value, seen + 1)) is not None:
                    return found
        return None

    def function(self, target: ast.expr) -> Function | None:
        """The function of this file that ``target`` names: ``scan``, ``self.scan``,
        ``agent.scan`` for an ``agent = Agent()``."""
        if isinstance(target, ast.Name):
            for k, scope in enumerate(self.around(target)):
                if target.id in scope.functions and (
                        k == 0 or not isinstance(scope.node, ast.ClassDef)):
                    return scope.functions[target.id]
            return None
        if not isinstance(target, ast.Attribute):
            return None
        if leaf(target.value) in ("self", "cls"):
            holder = self._class_around(self.scope_of.get(id(target)))
        elif target.attr in self._methods:
            holder = self._class(target.value)
        else:
            return None
        return holder.functions.get(target.attr) if holder is not None else None

    # --- values ----------------------------------------------------------------------------------
    def _holder(self, node: ast.Name) -> tuple[Scope, bool] | None:
        """The scope whose variable ``node`` reads, and whether that is its own function."""
        own = True
        for k, scope in enumerate(self.around(node)):
            visible = k == 0 or not isinstance(scope.node, ast.ClassDef)
            if visible and node.id in scope.names and node.id not in scope.outer:
                return scope, own
            if not isinstance(scope.node, _COMPREHENSIONS):
                own = False
        return None

    def values(self, node: ast.Name) -> list[Binding]:
        """What ``node`` may hold where it is read."""
        found = self._holder(node)
        if found is None:
            return []
        scope, own = found
        # Another function reads what the name holds once the code around it has run.
        at, block = (_start(node), self._block_of.get(id(node))) if own else (_END, None)
        bindings = scope.names[node.id]
        loops = [b for b in self._up(block) if b.part == "body" and isinstance(
            b.stmt, (ast.While, ast.For, ast.AsyncFor))]
        out: list[Binding] = []
        last: Binding | None = None
        first = bisect.bisect_right(bindings, at, key=lambda b: b.at)
        for k in range(first - 1, -1, -1):
            self.spend()
            b = bindings[k]
            if not loops and self._other_branch(b.block, block):
                continue
            out.append(b)
            if self._runs_before(b.block, block):
                last = b
                break
        around = [loop for loop in loops if last is None or not self._runs_before(loop, last.block)]
        if around:  # what an earlier turn of the loop left
            for b in bindings[first:]:
                self.spend()
                if self._runs_before(around[-1], b.block):
                    out.append(b)
        if not own:
            return out
        checked = self._checked_from(node, self._function_scope(self.scope_of[id(node)]), block)
        return [b for b in out if b.at >= checked] if checked is not None else out

    def _up(self, block: _Block | None) -> Iterator[_Block]:
        while block is not None:
            self.spend()
            yield block
            block = block.parent

    def _runs_before(self, block: _Block | None, use: _Block | None) -> bool:
        """Whether code of ``use`` runs only after ``block`` was entered: it is around it."""
        if block is None:
            return True
        return any(b is block for b in self._up(use))

    def _other_branch(self, block: _Block | None, use: _Block | None) -> bool:
        parts = {id(b.stmt): b.part for b in self._up(use) if isinstance(b.stmt, ast.If)}
        return bool(parts) and any(
            parts.get(id(b.stmt), b.part) != b.part for b in self._up(block))

    def given_to(self, param: ast.arg, func: Function) -> list[ast.expr]:
        """The arguments the calls of the file hand to ``param``."""
        names = parameters(func)
        out = []
        for args, keywords in self._sites.get(id(func), ()):
            self.spend()
            if param.arg in names and names.index(param.arg) < len(args):
                out.append(args[names.index(param.arg)])
            else:
                out += [k.value for k in keywords if k.arg == param.arg]
        return out

    def param_values(self, node: ast.Name, param: ast.arg) -> list[ast.expr]:
        """The arguments behind ``node``, which reads ``param``."""
        found = self._holder(node)
        func = found[0].node if found is not None else None
        return self.given_to(param, func) if isinstance(func, _FUNCS) else []

    def imported(self, node: ast.AST) -> str:
        """What ``node`` names when it is an imported name and nothing else (``requests``)."""
        if not isinstance(node, ast.Name):
            return ""
        values = {b.value if isinstance(b.value, str) else "" for b in self.values(node)}
        return values.pop() if len(values) == 1 else ""

    def feeding(self, expr: ast.expr, *more: ast.expr) -> Iterator[ast.AST]:
        """Every expression a value written in ``expr`` is made of, followed through names,
        parameters, what functions of the file return and what is put into an object."""
        stack: list[ast.AST] = [expr, *more]
        seen: set[int] = set()
        while stack:
            node = stack.pop()
            if id(node) in seen:
                continue
            seen.add(id(node))
            self.spend()
            yield node
            if isinstance(node, ast.Name):
                for b in self.values(node):
                    if isinstance(b.value, ast.arg):
                        stack += self.param_values(node, b.value)
                    elif isinstance(b.value, ast.AST):
                        stack.append(b.value)
                found = self._holder(node)
                if found is not None:
                    stack += found[0].parts.get(node.id, ())
                continue
            if isinstance(node, ast.Call) and (func := self.function(node.func)) is not None:
                stack += self.returned.get(id(func), ())
            stack.extend(ast.iter_child_nodes(node))

    # --- checks against the author's own list ----------------------------------------------------
    def _checked_from(
        self, node: ast.Name, scope: Scope, block: _Block | None
    ) -> tuple[int, int] | None:
        """Where the last check stands that ``node`` has passed, or None."""
        best: tuple[int, int] | None = None
        for b in self._up(block):
            if isinstance(b.stmt, ast.If) and node.id in self._sure(b.stmt.test, b.part == "body"):
                best = max(best or (0, 1), _start(b.stmt))
        for at, around in scope.checks.get(node.id, ()):
            self.spend()
            if at <= _start(node) and self._runs_before(around, block):
                best = max(best or (0, 1), at)
        return best

    def _note_checks(
        self, stmt: ast.If | ast.Assert, scope: Scope, block: _Block | None
    ) -> None:
        scope = self._function_scope(scope)
        if isinstance(stmt, ast.Assert):
            for name in self._sure(stmt.test, True):
                scope.checks.setdefault(name, []).append((_start(stmt), block))
            return
        leaves = isinstance(stmt.body[-1], _LEAVES)
        given = {t.id for s in stmt.body if isinstance(s, ast.Assign) for t in s.targets
                 if isinstance(t, ast.Name)}
        if not leaves and not given:
            return
        for name in self._sure(stmt.test, False):
            if leaves or name in given:
                scope.checks.setdefault(name, []).append((_start(stmt), block))

    def _sure(self, test: ast.expr, holds: bool, depth: int = 0) -> set[str]:
        """The names that are one of the author's values when ``test`` is true (``holds``) or
        false."""
        self.spend()
        if depth > 20:
            return set()
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self._sure(test.operand, not holds, depth + 1)
        if isinstance(test, ast.BoolOp):
            parts = [self._sure(v, holds, depth + 1) for v in test.values]
            every = isinstance(test.op, ast.And) == holds
            return set().union(*parts) if every else set.intersection(*parts)
        if isinstance(test, ast.Name):
            values = self.values(test) if depth < 3 else []
            only = values[0].value if len(values) == 1 else None
            return self._sure(only, holds, depth + 3) if isinstance(only, (
                ast.Compare, ast.BoolOp, ast.UnaryOp)) else set()
        if not isinstance(test, ast.Compare) or len(test.ops) != 1:
            return set()
        left, op, right = test.left, test.ops[0], test.comparators[0]
        # `c.strip() == "x"` is about all of c, `environ.get("PATH_INFO") == "/x"` about one field.
        while isinstance(left, ast.Call) and isinstance(left.func, ast.Attribute) \
                and left.func.attr in _WHOLE_TEXT:
            left = left.func.value
        if isinstance(left, ast.NamedExpr):
            left = left.target
        if not isinstance(left, ast.Name):
            return set()
        listed = isinstance(op, ast.In if holds else ast.NotIn) and self._own_values(right)
        same = isinstance(op, ast.Eq if holds else ast.NotEq) and isinstance(right, ast.Constant)
        return {left.id} if listed or same else set()

    def _own_values(self, node: ast.expr) -> bool:
        """Whether ``node`` is a collection that holds something: ``in ("",)`` checks nothing."""
        if isinstance(node, ast.Name):
            written = [b.value for b in self.values(node)
                       if isinstance(b.value, (ast.List, ast.Tuple, ast.Set, ast.Constant))]
            return all(self._own_values(v) for v in written)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return any(not isinstance(e, ast.Constant) or str(e.value or "").strip()
                       for e in node.elts)
        return not isinstance(node, (ast.Constant, ast.JoinedStr))


def sole_value(node: ast.expr) -> ast.expr:
    """``c`` of ``f"{c}"``: a text that is nothing but one value."""
    if isinstance(node, ast.JoinedStr) and len(node.values) == 1 and isinstance(
            node.values[0], ast.FormattedValue):
        return node.values[0].value
    return node


def holds(
    names: Names, node: ast.expr, source: Callable[[ast.expr], bool],
    through: Callable[[ast.expr], Iterable[ast.expr]],
) -> bool:
    """Whether ``node`` can be a value ``source`` knows, whole: ``through`` names the parts of an
    expression that are still all of it (``x`` of ``x.strip()``)."""
    stack = [node]
    seen: set[int] = set()
    while stack:
        cur = stack.pop()
        if id(cur) in seen:
            continue
        seen.add(id(cur))
        names.spend()
        if source(cur):
            return True
        if isinstance(cur, ast.Name):
            for b in names.values(cur):
                if isinstance(b.value, ast.arg):
                    stack += names.param_values(cur, b.value)
                elif isinstance(b.value, ast.expr):
                    stack.append(b.value)
        elif isinstance(cur, (ast.Await, ast.NamedExpr)):
            stack.append(cur.value)
        elif isinstance(cur, ast.BoolOp):
            stack += cur.values
        elif isinstance(cur, ast.IfExp):
            for part, when in ((cur.body, True), (cur.orelse, False)):
                if leaf(part) not in names._sure(cur.test, when):
                    stack.append(part)
        elif isinstance(cur, ast.JoinedStr):
            if (whole := sole_value(cur)) is not cur:
                stack.append(whole)
        else:
            if isinstance(cur, ast.Call) and (func := names.function(cur.func)) is not None:
                stack += names.returned.get(id(func), ())
            stack += through(cur)
    return False
