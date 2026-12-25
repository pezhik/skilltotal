"""A small value flow for one JavaScript or TypeScript file: which names hold a given value.

Reads the code view (comments, regexes and string contents blanked, same offsets), pairs its
brackets, and resolves each name to the scope that declares it, so a bundle's hundred one-letter
``t`` stay a hundred variables. ``Flow.follow`` then spreads a mark from the expressions the caller
names as sources through assignments, destructuring, returns, arguments, callbacks and promises,
until nothing changes. Over-approximate inside one expression, exact about scopes. All the work on
a file comes out of one budget in proportion to its size, so nothing written in it makes the
reading quadratic. Parsing only: nothing is run.
"""

from __future__ import annotations

import bisect
import copy
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from itertools import islice
from typing import TypeVar

Span = tuple[int, int]
_Key = TypeVar("_Key")
# A variable: its name and the scope that declares it.
Variable = tuple[str, Span]

_BRACKET = re.compile(r"[()\[\]{}]")
_CLOSES = {")": "(", "]": "[", "}": "{"}
_WORD = re.compile(r"[A-Za-z_$][\w$]*")
_NAME = r"[A-Za-z_$][\w$]*"
_INK = re.compile(r"\S")
_STOP = re.compile(r"[()\[\]{},;\n]")
_ASSIGN = re.compile(r"(?<![=!<>*/%&^-])(?:\?\?|\|\||\+)?=(?![=>])")
_TARGET = re.compile(rf"({_NAME}(?:\s{{0,8}}\.\s{{0,8}}#?{_NAME}){{0,6}})\s{{0,40}}$")
_TYPED_TARGET = re.compile(rf"\b(?:const|let|var)\s+({_NAME})\s{{0,8}}[!?]?:[^=;\n]{{1,80}}$")
_DECLARES = re.compile(r"(?<![\w$.])(const|let|var)(?:\s+|(?=[{\[]))")
_CATCH = re.compile(r"(?<![\w$.])catch\s{0,8}\(")
_FUNCTION = re.compile(rf"(?<![\w$.])function\s{{0,8}}\*?\s{{0,8}}({_NAME})?\s{{0,8}}\(")
_METHOD = re.compile(rf"(?<![\w$.])({_NAME})\s{{0,8}}\(")
# `"lib/a.js"(exports, module) {...}`: how a bundler writes a module down.
_QUOTED_METHOD = re.compile(r"[\"']\s{0,8}\(")
_CLASS = re.compile(r"(?<![\w$.])class(?=[\s{])")
_CLASS_HEAD = re.compile(r"[({\[]|[^\w$\s.,<>]")
_ARROW = re.compile(r"=>")
_ARROW_NAME = re.compile(rf"({_NAME})\s{{0,8}}$")
_NAMED_BEFORE = re.compile(rf"({_NAME})\s{{0,8}}(=|:)\s{{0,8}}(?:async\s{{1,8}})?$")
_RETURN = re.compile(r"(?<![\w$.])(?:return|yield)(?![\w$])")
_FOR_OF = re.compile(r"(?<![\w$.])for\s{0,8}(?:await\s{0,8})?\(\s{0,8}(?:const|let|var)"
                     r"(?:\s+|(?=[{\[]))")
_OF = re.compile(r"(?:\s|(?<=[\]}]))of(?![\w$])")
_IMPORT = re.compile(r"(?<![\w$.])import\s([^;()\"'`]{1,2000}?)\sfrom(?![\w$])")
_NOT_METHODS = frozenset({
    "if", "for", "while", "switch", "catch", "with", "function", "return", "typeof", "await",
    "new", "super", "do", "else", "in", "of", "void", "delete", "throw", "yield", "case",
})
# Methods that hand what they are called on to the function they are given.
_HANDS_ON = re.compile(r"\.\s{0,8}(then|map|forEach|flatMap|on|once|reduce|finally)\s{0,8}\(")
_COLLECTS = re.compile(
    rf"(?<![\w$.])({_NAME})\s{{0,8}}\.\s{{0,8}}(?:push|unshift|set|add)\s{{0,8}}\(")
_COLLECTED_BEFORE = re.compile(rf"{_NAME}\s{{0,8}}\.\s{{0,8}}$")
# `Buffer.from(x)` is not the `from` of a class in the file.
_BUILT_IN = re.compile(
    r"(?<![\w$.])(?:Array|Buffer|Date|JSON|Math|Number|Object|Promise|Reflect|String|Symbol"
    r"|console|process|\w{3,7}Array)\s{0,8}\.\s{0,8}$")
# Methods arrays, functions, promises, strings and streams have: `list.push(x)` is one of a class in
# the file only where it is called on `this`.
_EVERYDAY = frozenset({
    "add", "apply", "bind", "call", "catch", "concat", "emit", "end", "entries", "every", "filter",
    "find", "forEach", "has", "indexOf", "join", "keys", "map", "match", "on", "once", "pipe",
    "pop", "push", "reduce", "replace", "resolve", "reverse", "set", "shift", "slice", "some",
    "sort", "splice", "split", "substr", "substring", "test", "then", "toString", "trim",
    "unshift", "values", "write",
})
_ON_THIS = re.compile(r"(?<![\w$.])this\s{0,8}\.\s{0,8}$")
# How far a value is followed, in calls: each time it is given to a function or returned from one is
# a step, kept in the bits of a mark above the offset. A loader has a few. In a large bundle a value
# followed further ends up everywhere, because a field of an object stands for the whole object.
# `x.from(data)` is linked to every method called `from` in the file; when there are several, most
# of these links are wrong, so one costs more.
_STEP = 1 << 40
_MAX_STEPS = 4
_GUESSED_STEPS = 3
_MAX_NAMESAKES = 16
_CONTINUES_AFTER = frozenset("=+-*/%&|^<>?:,.([{!~")
_CONTINUES_BEFORE = frozenset(".?:+-*/%&|^=<>,)]")

_MAX_ROUNDS = 40
_MAX_MARKED = 20_000
_MAX_ARGUMENTS = 1_000
# A file with more functions or assignments than this is a large bundle: read this many.
_MAX_FACTS = 200_000
# How far out of nested brackets, or back over a name's declarations, one lookup goes.
_MAX_CLIMB = 400
_MAX_CALLS = 50_000
# The work one file may cost: a unit is about one step of a loop, or this many characters handed
# to a regex or a string method. Real bundles stay under half of it (measured).
_WORK_BASE = 500_000
_WORK_PER_CHAR = 30
_CHARS_PER_UNIT = 8
_WORK_MOST = 16_000_000


# The work of all the files of one scan together: this much, and so much more per character.
_POOL_BASE = 20_000_000
_POOL_PER_CHAR = 15
_SLICE = 200_000


class Pool:
    """The work one scan may spend on following values, whatever the number of files. A flow takes
    ``slice`` of it at a time, and pays ``per_namesake`` for each function a call reaches when its
    name is declared more than once."""

    def __init__(self, chars: int = 0, base: int = _POOL_BASE, slice: int = _SLICE,
                 per_namesake: int = 0) -> None:
        self.left = base + _POOL_PER_CHAR * chars
        self.slice = slice
        self.per_namesake = per_namesake


class WorkLimit(Exception):
    """The budget of a file ran out: it is built so that following it takes far too long."""


def _enclosing(spans: list[Span]) -> list[int]:
    """For each of ``spans``, sorted and nested, the position of the one around it, or -1."""
    out: list[int] = []
    around: list[int] = []
    for k, span in enumerate(spans):
        while around and spans[around[-1]][1] < span[1]:
            around.pop()
        out.append(around[-1] if around else -1)
        around.append(k)
    return out


@dataclass
class _Function:
    params: list[list[str]]
    body: Span
    braced: bool
    whole: Span
    name: str = ""  # the name `function name(` gives itself
    method: str = ""
    holder: Variable | None = None


@dataclass
class Flow:
    """``view``: the code view of one file."""

    view: str
    marked: dict[Variable, int] = field(default_factory=dict)
    pool: Pool = field(default_factory=Pool)

    def __post_init__(self) -> None:
        self.end = len(self.view)
        self._whole: Span = (0, self.end)
        self.left = 0
        self._quota = min(_WORK_BASE + _WORK_PER_CHAR * self.end, _WORK_MOST)
        self.exhausted = False
        self._hot: list[int] = []
        self._pair_brackets()
        words = list(_WORD.finditer(self.view))
        self._word_starts = [m.start() for m in words]
        self._words = [m.group() for m in words]
        self._scopes: dict[str, list[Span]] = {}
        self._parents: dict[str, list[int]] = {}
        self._find_classes()
        self.functions: list[_Function] = []
        self._find_functions()
        self._declare()
        self._name_functions()
        self._assignments = list(self._find_assignments())
        self._returns = self._find_returns()
        self._members: dict[Variable, int] = {}
        self._returning: dict[Variable, int] = {}
        self._returning_methods: dict[str, int] = {}
        self._sources: list[int] = []
        self._changes = 0

    def again(self) -> Flow:
        """The same file with nothing marked, to follow another value without reading it anew."""
        other = copy.copy(self)
        other.marked, other._members, other._returning = {}, {}, {}
        other._returning_methods, other._sources, other._hot = {}, [], []
        other._changes = other.left = 0
        return other

    def spend(self, steps: int = 1, chars: int = 0) -> None:
        """Take work out of the budget, before it is done."""
        self.left -= steps + chars // _CHARS_PER_UNIT
        while self.left < 0:
            more = min(self._quota, self.pool.left, max(self.pool.slice, -self.left))
            if more <= 0:
                self.exhausted = True
                raise WorkLimit
            self.left += more
            self._quota -= more
            self.pool.left -= more

    # --- structure -------------------------------------------------------------------------------
    def _pair_brackets(self) -> None:
        self.closer: dict[int, int] = {}
        self.opener: dict[int, int] = {}
        self._parent: dict[int, int] = {}
        opens: list[int] = []
        stack: list[int] = []
        view = self.view
        for m in _BRACKET.finditer(view):
            at, ch = m.start(), m.group()
            if ch in "([{":
                self._parent[at] = stack[-1] if stack else -1
                opens.append(at)
                stack.append(at)
                continue
            # A bracket that pairs with none is passed over; one left open closes with its parent.
            for k in range(len(stack) - 1, max(-1, len(stack) - 9), -1):
                if view[stack[k]] == _CLOSES[ch]:
                    for left in stack[k + 1:]:
                        self.closer[left] = at
                    self.closer[stack[k]] = at
                    self.opener[at] = stack[k]
                    del stack[k:]
                    break
        for left in stack:
            self.closer[left] = self.end
        self._opens = opens

    def _around(self, at: int) -> Iterator[int]:
        """The brackets open at ``at``, innermost first."""
        k = bisect.bisect_left(self._opens, at) - 1
        if k < 0:
            return
        opened = self._opens[k]
        for _ in range(_MAX_CLIMB):
            if opened < 0:
                return
            self.spend(4)
            if self.closer[opened] >= at:
                yield opened
            opened = self._parent[opened]

    def _block(self, at: int) -> Span:
        for opened in self._around(at):
            if self.view[opened] == "{":
                return opened, self.closer[opened]
        return self._whole

    def _find_classes(self) -> None:
        bodies = []
        for m in _CLASS.finditer(self.view):
            at = m.end()
            for _ in range(20):  # `class A extends mixin({...}) {`
                head = _CLASS_HEAD.search(self.view, at, at + 1000)
                if head is None or head.group() not in "([{":
                    break
                if head.group() == "{":
                    bodies.append((head.start(), self.closer[head.start()]))
                    break
                at = self.closer[head.start()] + 1
        self._classes = sorted(set(bodies))
        self._class_starts = [start for start, _ in self._classes]
        self._class_around = _enclosing(self._classes)

    def _class_of(self, at: int) -> Span | None:
        """The body of the innermost class around ``at``."""
        k = bisect.bisect_left(self._class_starts, at) - 1
        self.spend(2)
        while k >= 0 and self._classes[k][1] < at:
            self.spend(2)
            k = self._class_around[k]
        return self._classes[k] if k >= 0 else None

    def _is_private(self, at: int) -> bool:
        return self.view[at - 1:at] == "#"

    def _private_method(self, name: str, at: int) -> str:
        """What a private method goes by: `#run` of one class is not that of another."""
        body = self._class_of(at)
        return f"#{name}:{body[0] if body is not None else ''}"

    def _names_a_field(self, at: int, after: str) -> bool:
        """Whether the word at ``at`` declares a field (`#data;`, `data = 1;` in a class body)."""
        if after not in (";", "=", "}", "") or not self._classes:
            return False
        body = self._class_of(at)
        return body is not None and self._block(at) == body

    def _function_around(self, at: int) -> _Function | None:
        k = bisect.bisect_right(self._body_starts, at) - 1
        self.spend(2)
        while k >= 0 and self.functions[k].body[1] <= at:
            self.spend(2)
            k = self._outer[k]
        return self.functions[k] if k >= 0 else None

    def expression_end(self, start: int, stop: int | None = None) -> int:
        """Where the expression starting at ``start`` ends: a comma, a semicolon, the bracket
        around it, or a line end no operator carries over."""
        view, stop = self.view, self.end if stop is None else stop
        at = start
        while True:
            m = _STOP.search(view, at, stop)
            self.spend(1, (stop if m is None else m.start()) - at)
            if m is None:
                return stop
            ch = m.group()
            if ch in "([{":
                at = self.closer.get(m.start(), stop) + 1
                if at >= stop:
                    return stop
                continue
            if ch != "\n":
                return m.start()
            before = view[start:m.start()].rstrip()[-1:] if m.start() - start < 400 else (
                view[m.start() - 400:m.start()].rstrip()[-1:])
            after = view[m.end():m.end() + 400].lstrip()[:1]
            if before and before not in _CONTINUES_AFTER and after not in _CONTINUES_BEFORE:
                return m.start()
            at = m.end()

    def arguments(self, opened: int) -> list[Span]:
        """The arguments of the call whose bracket opens at ``opened``."""
        end = self.closer.get(opened, self.end)
        out: list[Span] = []
        at = opened + 1
        while at < end:
            if len(out) >= _MAX_ARGUMENTS:
                self.exhausted = True
                break
            stop = at
            while stop < end:
                stop = self.expression_end(stop, end)
                if stop < end and self.view[stop] != ",":
                    stop += 1  # a line end or a stray `;` inside the brackets
                    continue
                break
            if _INK.search(self.view, at, stop):
                out.append((at, stop))
            at = stop + 1
        return out

    def _pattern_names(self, start: int, end: int) -> list[str]:
        names: list[str] = []
        for k in range(bisect.bisect_left(self._word_starts, start),
                       bisect.bisect_left(self._word_starts, end)):
            if len(names) >= _MAX_ARGUMENTS:
                self.exhausted = True
                break
            self.spend()
            at, word = self._word_starts[k], self._words[k]
            if self.view[at + len(word):at + len(word) + 20].lstrip()[:1] != ":":
                names.append(word)
        return names

    def _find_functions(self) -> None:
        view, found = self.view, []
        for m in _FUNCTION.finditer(view):
            opened = m.end() - 1
            body = self._braced_body(self.closer.get(opened, self.end) + 1)
            if body is not None:
                found.append(_Function(self._params(opened), body, True, (m.start(), body[1]),
                                       name=m.group(1) or ""))
        for m in _METHOD.finditer(view):
            if m.group(1) in _NOT_METHODS:
                continue
            opened = m.end() - 1
            close = self.closer.get(opened, self.end)
            body = self._braced_body(close + 1)
            if body is None or view[max(0, m.start() - 12):m.start()].rstrip().endswith("function"):
                continue
            name = m.group(1)
            if self._is_private(m.start()):
                name = self._private_method(name, m.start())
            found.append(_Function(self._params(opened), body, True, (m.start(), body[1]),
                                   method=name))
        self._modules: dict[Span, _Function] = {}
        for m in _QUOTED_METHOD.finditer(view):
            opened = m.end() - 1
            body = self._braced_body(self.closer.get(opened, self.end) + 1)
            if body is not None:
                f = _Function(self._params(opened), body, True, (m.start(), body[1]))
                self._modules[f.whole] = f
                found.append(f)
        for m in _ARROW.finditer(view):
            before = len(view[:m.start()].rstrip()) if m.start() < 40 else (
                m.start() - 40 + len(view[m.start() - 40:m.start()].rstrip()))
            if before and view[before - 1] == ")":
                opened = self.opener.get(before - 1, -1)
                if opened < 0:
                    continue
                start, params = opened, self._params(opened)
            else:
                name = _ARROW_NAME.search(view, max(0, before - 100), before)
                if name is None:
                    continue
                start, params = name.start(), [[name.group(1)]]
            body = self._braced_body(m.end())
            braced = body is not None
            if body is None:
                at = m.end() + len(view[m.end():m.end() + 200]) - len(
                    view[m.end():m.end() + 200].lstrip())
                body = (at, self.expression_end(at))
            found.append(_Function(params, body, braced, (start, body[1])))
            if len(found) >= _MAX_FACTS:
                self.exhausted = True
                break
        found.sort(key=lambda f: f.body)
        self.functions = found
        self._body_starts = [f.body[0] for f in found]
        self._outer = _enclosing([f.body for f in found])

    def _braced_body(self, at: int) -> Span | None:
        text = self.view[at:at + 200]
        gap = len(text) - len(text.lstrip())
        opened = at + gap
        if text[gap:gap + 1] != "{":
            return None
        return opened, self.closer.get(opened, self.end)

    def _params(self, opened: int) -> list[list[str]]:
        out = []
        for start, end in self.arguments(opened):
            self.spend(1, end - start)
            default = self.view.find("=", start, end)
            out.append(self._pattern_names(start, end if default < 0 else default))
        return out

    def _declare(self) -> None:
        def add(names: Iterable[str], scope: Span) -> None:
            for name in names:
                self._scopes.setdefault(name, []).append(scope)

        for f in self.functions:
            for names in f.params:
                add(names, f.whole)
        for m in _CATCH.finditer(self.view):
            opened = m.end() - 1
            body = self._braced_body(self.closer.get(opened, self.end) + 1)
            if body is not None:
                for names in self._params(opened):
                    add(names, (m.start(), body[1]))
        for m in _DECLARES.finditer(self.view):
            if m.group(1) == "var":
                around = self._function_around(m.start())
                scope = around.body if around is not None else self._whole
            else:
                scope = self._block(m.start())
            at = m.end()
            for _ in range(2000):
                name = _WORD.match(self.view, at)
                if name is not None:
                    add([name.group()], scope)
                elif self.view[at:at + 1] in ("{", "["):
                    add(self._pattern_names(at, self.closer.get(at, self.end)), scope)
                else:
                    break
                end = self.expression_end(at)
                if self.view[end:end + 1] != ",":
                    break
                at = end + 1 + len(self.view[end + 1:end + 200]) - len(
                    self.view[end + 1:end + 200].lstrip())
        for m in _IMPORT.finditer(self.view):
            add((w for w in _WORD.findall(m.group(1)) if w not in ("as", "type")), self._whole)

    def _name_functions(self) -> None:
        for f in self.functions:
            if f.name:
                scope = self._block(f.whole[0])
                self._scopes.setdefault(f.name, []).append(scope)
                f.holder = (f.name, scope)
        for scopes in self._scopes.values():
            scopes.sort(key=lambda s: (s[0], -s[1]))
        for f in self.functions:
            if f.name or f.method:
                continue
            if f.whole in self._modules:
                self._name_module(f)
                continue
            before = _NAMED_BEFORE.search(self.view, max(0, f.whole[0] - 160), f.whole[0])
            if before is None:
                continue
            if before.group(2) == "=" and self.view[before.start() - 1:before.start()] != ".":
                f.holder = self.variable(before.group(1), before.start())
            else:
                f.method = before.group(1)
        self._by_holder: dict[Variable, list[_Function]] = {}
        self._by_method: dict[str, list[_Function]] = {}
        for f in self.functions:
            if f.holder is not None:
                self._by_holder.setdefault(f.holder, []).append(f)
            elif f.method:
                self._by_method.setdefault(f.method, []).append(f)

    def _name_module(self, f: _Function) -> None:
        """`var load = wrap({ "a.js"(exports, module) {...} })`: `load()` gives what the function
        puts in `exports`."""
        around = self._parent.get(self._block(f.whole[0])[0], -1)
        if around < 0 or self.view[around] != "(":
            return
        low = max(0, around - 160)
        named = re.search(rf"({_NAME})\s{{0,8}}=[^=;(){{}}]{{0,100}}$", self.view[low:around])
        if named is not None:
            f.holder = self.variable(named.group(1), low + named.start())

    def _exported_by(self, member: Variable) -> _Function | None:
        """The bundled module that hands out ``member``, or None."""
        path, scope = member
        f = self._modules.get(scope)
        if f is None or f.holder is None:
            return None
        parts = path.split(".")
        k = next((k for k, names in enumerate(f.params[:2]) if parts[0] in names), None)
        return f if k == 0 or k == 1 and parts[1] == "exports" else None

    def _member(self, path: str, at: int) -> Variable:
        """``path`` (`s.code`) with the scope of the object it is a member of: in a bundle every
        file has an `s`."""
        if "#" in path:
            # A private name means one field of the class around it, whatever holds the object.
            body = self._class_of(at)
            return "#" + path.rsplit("#", 1)[-1], self._whole if body is None else body
        owner = path.partition(".")[0]
        if owner != "this":
            return path, self.variable(owner, at)[1]
        return path, self._this(at)

    def _this(self, at: int) -> Span:
        """The braces of the class or the object whose method ``at`` is in."""
        f = self._function_around(at)
        while f is not None and not f.method:
            f = self._function_around(f.whole[0] - 1) if f.whole[0] else None
        scope = self._whole if f is None else self._block(f.whole[0])
        body = self._class_of(at)
        return body if body is not None and body[0] > scope[0] else scope

    def functions_named(self, name: str, at: int) -> list[_Function]:
        """The functions of the file that the word ``name`` means at ``at``."""
        return self._by_holder.get(self.variable(name, at), [])

    def variable(self, name: str, at: int) -> Variable:
        """The variable ``name`` is at ``at``: the innermost scope around it that declares it."""
        if name == "this":
            return name, self._this(at)
        scopes = self._scopes.get(name)
        if not scopes:
            return name, self._whole
        # Scopes nest, so the last one that starts before ``at`` and is still open is innermost.
        k = bisect.bisect_right(scopes, (at, self.end + 1)) - 1
        parents = self._parents.get(name)
        if parents is None:
            parents = self._parents[name] = _enclosing(scopes)
        self.spend(2)
        while k >= 0 and scopes[k][1] < at:
            self.spend(2)
            k = parents[k]
        return name, scopes[k] if k >= 0 else self._whole

    def _find_assignments(self) -> Iterator[tuple[list[Variable], str, Span]]:
        """``(variables, member path, value)`` of each assignment."""
        for k, m in enumerate(_ASSIGN.finditer(self.view)):
            if k >= _MAX_FACTS:
                self.exhausted = True
                return
            self.spend(20)
            low = max(0, m.start() - 300)
            before = self.view[low:m.start()].rstrip()
            at = low + len(before)
            value = (m.end(), self.expression_end(m.end()))
            if before[-1:] in ("}", "]"):
                opened = self.opener.get(at - 1, -1)
                if opened < 0:
                    continue
                names = self._pattern_names(opened, at)
                if before[-1] == "]" and opened and (
                        self.view[opened - 1].isalnum() or self.view[opened - 1] in "_$"):
                    owner = _ARROW_NAME.search(self.view, max(0, opened - 100), opened)
                    names = [owner.group(1)] if owner else []
                yield [self.variable(n, opened) for n in names], "", value
                continue
            # Read back from the `=`: this runs for every assignment of a file.
            first = len(before)
            while first and (before[first - 1].isalnum() or before[first - 1] in "_$.#"):
                first -= 1
            typed = _TYPED_TARGET.search(before) if ":" in before[max(0, first - 80):] and (
                before[max(0, first - 1):first] != "{") else None
            if typed is not None:
                yield [self.variable(typed.group(1), low + typed.start(1))], "", value
                continue
            path = before[first:].lstrip(".")
            if not path or path[0].isdigit():
                continue
            if "." not in path and self._names_a_field(low + first, "="):
                path = path if path[0] == "#" else f"this.{path}"
                yield [], path, value
                continue
            if "." in path or "#" in path:
                yield [], path, value
            else:
                yield [self.variable(path, low + first)], "", value

    def _find_returns(self) -> list[tuple[_Function, Span]]:
        out = [(f, f.body) for f in self.functions if not f.braced]
        for k, m in enumerate(_RETURN.finditer(self.view)):
            if k >= _MAX_FACTS:
                self.exhausted = True
                break
            f = self._function_around(m.start())
            if f is not None:
                out.append((f, (m.end(), self.expression_end(m.end()))))
        return out

    # --- the flow --------------------------------------------------------------------------------
    def follow(self, sources: Iterable[int]) -> None:
        """Mark what holds a value made at one of ``sources`` (offsets), as far as it travels, or as
        far as the budget goes (``exhausted``)."""
        self._sources = sorted(sources)
        if not self._sources:
            return
        try:
            self._spread()
        except WorkLimit:
            self.left, self._quota = 0, _WORK_BASE  # to look at what runs, with what is marked
        self._hot = self._hot_words()

    def _spread(self) -> None:
        calls = [(m.start(1), m.group(1), m.end() - 1) for m in _METHOD.finditer(self.view)
                 if m.group(1) not in _NOT_METHODS]
        members = [(m.start(1), m.group(1), m.end() - 1) for m in re.finditer(
            rf"\.\s{{0,8}}({_NAME})\s{{0,8}}\(", self.view) if m.group(1) in self._by_method
            and self._is_own_method(m.group(1), m.start(1))]
        for at, name, opened in calls:
            if self._is_private(at) and (
                    own := self._private_method(name, at)) in self._by_method:
                members.append((at, own, opened))
        holders = {name for name, _ in self._by_holder}
        calls = [c for c in calls if c[1] in holders and not self._is_private(c[0])]
        self._handed = [(m.start(), m.end() - 1) for m in islice(
            _HANDS_ON.finditer(self.view), _MAX_CALLS + 1)]
        if len(self._handed) > _MAX_CALLS:
            self.exhausted = True
        self._loops = list(_FOR_OF.finditer(self.view))
        self._collects = list(_COLLECTS.finditer(self.view))
        for _ in range(_MAX_ROUNDS):
            self._hot = self._hot_words()
            before = self._changes
            self._round(calls, members)
            if self._changes == before:
                break
            if self._size() > _MAX_MARKED:
                self.exhausted = True
                break
        else:
            self.exhausted = True

    def _hot_words(self) -> list[int]:
        """The words (as positions in ``_words``) that may read a marked value: any other needs no
        lookup."""
        names = {name for name, _ in (*self.marked, *self._returning)}
        names.update(m.strip("#").partition(":")[0] for m in self._returning_methods)
        names.update(path.rsplit(".", 1)[-1].strip("#") for path, _ in self._members)
        return [k for k, word in enumerate(self._words) if word in names] if names else []

    def returns_it(self) -> set[str]:
        """The names of the functions that return a marked value."""
        return {name for name, _ in self._returning} | set(self._returning_methods)

    def function_given(self, start: int, end: int) -> str:
        """The name of the function around ``start`` when a parameter of it is read in
        ``start``..``end``, else ""."""
        self.spend(1, 8 * (end - start))
        words = set(_WORD.findall(self.view, start, end))
        f = self._function_around(start)
        while f is not None:
            if any(name in words for names in f.params for name in names):
                return f.method or (f.holder[0] if f.holder else "")
            f = self._function_around(f.whole[0] - 1) if f.whole[0] else None
        return ""

    def _size(self) -> int:
        return (len(self.marked) + len(self._members) + len(self._returning)
                + len(self._returning_methods))

    def _mark(self, table: dict[_Key, int], key: _Key, origin: int) -> None:
        """Note where ``key`` got its value, by the shortest way when there are several."""
        known = table.get(key)
        if known is None or origin // _STEP < known // _STEP:
            table[key] = origin
            self._changes += 1

    def _is_own_method(self, name: str, at: int) -> bool:
        """Whether the method called at ``at`` may be one the file defines."""
        low = max(0, at - 30)
        if name in _EVERYDAY:
            return _ON_THIS.search(self.view, low, at) is not None
        return _BUILT_IN.search(self.view, low, at) is None

    def _called(self, origin: int | None, method: str = "") -> int | None:
        """``origin`` one call further; ``method`` when the call is linked by that name alone."""
        if origin is None:
            return None
        several = len(self._by_method.get(method, ())) > 1
        origin += _STEP * (_GUESSED_STEPS if several else 1)
        return origin if origin // _STEP <= _MAX_STEPS else None

    def _round(
        self, calls: list[tuple[int, str, int]], members: list[tuple[int, str, int]]
    ) -> None:
        self.spend(len(self._assignments) + len(self._returns) + len(calls) + len(members))
        # Most values of a large file hold neither a source nor a word that matters this round.
        lit = sorted([*self._sources, *(self._word_starts[k] for k in self._hot), self.end + 1])
        for variables, path, value in self._assignments:
            if lit[bisect.bisect_left(lit, value[0])] >= value[1]:
                continue
            member = self._member(path, value[0]) if path else None
            if self._members.get(member, _STEP) < _STEP or variables and all(
                    self.marked.get(v, _STEP) < _STEP for v in variables):
                continue
            origin = self._origin(*value)
            if origin is None:
                continue
            if member is not None and not path.endswith(".length"):
                self._mark(self._members, member, origin)
                module = self._exported_by(member)
                if module is not None and module.holder is not None:
                    self._mark(self._returning, module.holder, origin)
            for v in variables:
                self._mark(self.marked, v, origin)
        for f, value in self._returns:
            if lit[bisect.bisect_left(lit, value[0])] >= value[1]:
                continue
            if self._returning.get(f.holder, _STEP) < _STEP or not (
                    f.holder or f.method):
                continue
            origin = self._origin(*value)
            if origin is not None and f.holder is not None:
                self._mark(self._returning, f.holder, origin)
            elif origin is not None:
                self._mark(self._returning_methods, f.method, origin)
        for at, name, opened in calls:
            meant = self._by_holder.get(self.variable(name, at), ())
            if self.pool.per_namesake and len(meant) > 1:
                self.spend(self.pool.per_namesake * len(meant))
            for f in meant:
                self._pass_arguments(f, opened)
        for _, name, opened in members:
            if len(self._by_method[name]) <= _MAX_NAMESAKES:
                for f in self._by_method[name]:
                    self._pass_arguments(f, opened, name)
        # `inflateRaw(blob, (err, out) => ...)`: the callback is given what the call makes.
        for source in self._sources:
            opened = self.view.find("(", source, source + 200)
            if opened >= 0:
                self._hand_to_callbacks(opened, source, skip_first=True)
        for dot, opened in self._handed:
            origin = self._origin(self.receiver_start(dot), dot)
            if origin is not None:
                self._hand_to_callbacks(opened, origin)
        for m in self._loops:
            close = self.closer.get(self.view.find("(", m.start()), self.end)
            self.spend(1, 8 * (close - m.end()))
            of = _OF.search(self.view, m.end(), close)
            if of is not None and (origin := self._origin(of.end(), close)) is not None:
                for name in self._pattern_names(m.end(), of.start()):
                    self._mark(self.marked, self.variable(name, m.end()), origin)
        for m in self._collects:
            opened = m.end() - 1
            origin = self._origin(opened + 1, self.closer.get(opened, self.end))
            if origin is not None and self._is_private(m.start()):
                if _COLLECTED_BEFORE.search(self.view, max(0, m.start() - 80), m.start() - 1):
                    self._mark(self._members, self._member(f"#{m.group(1)}", m.start()), origin)
            elif origin is not None:
                self._mark(self.marked, self.variable(m.group(1), m.start()), origin)

    def _pass_arguments(self, f: _Function, opened: int, method: str = "") -> None:
        for names, span in zip(f.params, self.arguments(opened), strict=False):
            if all(self.marked.get((n, f.whole), _STEP) < _STEP for n in names):
                continue
            origin = self._called(self._origin(*span), method)
            if origin is None:
                continue
            fields = self._fields(*span) if len(names) > 1 else {}
            for name in names:
                own = origin if name not in fields else self._called(
                    self._origin(*fields[name]), method)
                if own is not None:
                    self._mark(self.marked, (name, f.whole), own)

    def _fields(self, start: int, end: int) -> dict[str, Span]:
        """The values of an object written at ``start``..``end``, by name: `f({ a, b: x })` gives
        `x` to the `b` of `function f({ a, b })` and not to its `a`."""
        ink = _INK.search(self.view, start, end)
        if ink is None or ink.group() != "{" or self.closer.get(ink.start(), end) >= end:
            return {}
        out: dict[str, Span] = {}
        for low, high in self.arguments(ink.start()):
            at = _INK.search(self.view, low, high)
            name = _WORD.match(self.view, at.start()) if at is not None else None
            if name is None:
                return {}  # a spread or a computed name: any of them
            out[name.group()] = (low, high)
        return out

    def _hand_to_callbacks(self, opened: int, origin: int, *, skip_first: bool = False) -> None:
        for start, end in self.arguments(opened):
            ink = _INK.search(self.view, start, end)
            at = ink.start() if ink is not None else end
            for f in self._functions_from(at):
                params = f.params[1:] if skip_first and len(f.params) > 1 else f.params
                for names in params:
                    for name in names:
                        self._mark(self.marked, (name, f.whole), origin)

    def _functions_from(self, at: int) -> list[_Function]:
        k = bisect.bisect_left(self._body_starts, at)
        return [f for f in self.functions[k:k + 3] if at <= f.whole[0] <= at + 8]

    def receiver_start(self, dot: int) -> int:
        """Where the chain a member access at ``dot`` is made on starts."""
        at = dot
        for _ in range(64):
            self.spend(4)
            before = self.view[max(0, at - 200):at].rstrip()
            if not before:
                return at
            end = max(0, at - 200) + len(before)
            if before[-1] in ")]" and end - 1 in self.opener:
                at = self.opener[end - 1]
                continue
            name = re.search(r"[\w$.?]+$", before)
            if name is None or before[-1] not in ".?" and at != dot and (
                    self.view[at:at + 1] not in "([."):
                return at
            start = end - len(name.group())
            if start == at:
                return at
            at = start
            if self.view[at] not in ".?":
                return at
        return at

    def made_in(
        self, start: int, end: int, skip: Callable[[int], bool] | None = None
    ) -> int | None:
        """The offset of the source a value read in ``start``..``end`` was made at, or None."""
        origin = self._origin(start, end, skip)
        return None if origin is None else origin % _STEP

    def _origin(
        self, start: int, end: int, skip: Callable[[int], bool] | None = None
    ) -> int | None:
        """The source a value read in ``start``..``end`` was made at, or None. What a function
        written there does in braces is not what the expression is worth, except a promise's."""
        view = self.view
        best: int | None = None
        k = bisect.bisect_left(self._sources, start)
        while k < len(self._sources) and self._sources[k] < end:
            self.spend()
            if not self._in_nested_body(self._sources[k], start) and not (
                    skip and skip(self._sources[k])):
                return self._sources[k]
            k += 1
        for i in range(bisect.bisect_left(self._hot, start, key=self._word_starts.__getitem__),
                       len(self._hot)):
            word, at = self._words[self._hot[i]], self._word_starts[self._hot[i]]
            if at >= end:
                break
            self.spend(8)
            after = view[at + len(word):at + len(word) + 12].lstrip()[:1]
            private = self._is_private(at)
            member = private or view[max(0, at - 8):at].rstrip()[-1:] == "."
            origin: int | None = None
            if private and after == "(":
                method = self._private_method(word, at)
                origin = self._called(self._returning_methods.get(method), method)
            elif private:
                if view[max(0, at - 9):at - 1].rstrip()[-1:] == ".":
                    origin = self._members.get(self._member(f"#{word}", at))
            elif member:
                if view[max(0, at - 8):at].rstrip().endswith("..."):
                    member = False
                elif after == "(":
                    origin = self._called(self._returning_methods.get(word), word)
                    if origin is not None and not self._is_own_method(word, at):
                        origin = None
                elif self._members:
                    low = max(start, at - 120)
                    path = _TARGET.search(view[low:at + len(word)])
                    if path is not None:
                        origin = self._members.get(
                            self._member(re.sub(r"\s+", "", path.group(1)), at))
            if not member:
                if after == ":" and view[max(0, at - 40):at].rstrip()[-1:] in ("{", ","):
                    continue  # a property key
                if word == "this" and after == ".":
                    continue  # its own members say what they hold
                v = self.variable(word, at)
                origin = self.marked.get(v)
                if origin is not None and self._names_a_field(at, after):
                    continue
                if origin is None and after == "(":
                    origin = self._called(self._returning.get(v))
            if origin is not None and not self._in_nested_body(at, start) and not (
                    skip and skip(at)):
                if origin < _STEP:
                    return origin
                best = origin if best is None else min(best, origin)
        return best

    def _in_nested_body(self, at: int, start: int) -> bool:
        """Whether ``at`` is in the braces of a function that begins at or after ``start``, or is
        one of its parameters: `x.from = function (data) {...}` reads no `data`."""
        k = bisect.bisect_left(self._body_starts, at)
        if k < len(self.functions) and start <= self.functions[k].whole[0] <= at:
            return True
        f = self._function_around(at)
        while f is not None and f.whole[0] >= start:
            if f.braced and not self._promise_executor(f):
                return True
            f = self._function_around(f.whole[0] - 1) if f.whole[0] else None
        return False

    def _promise_executor(self, f: _Function) -> bool:
        head = self.view[max(0, f.whole[0] - 40):f.whole[0]]
        # A function called where it is written (`(() => {...})()`) is worth what it returns.
        return bool(re.search(r"new\s+Promise\s*\(\s*(?:async\s+)?$", head)) or (
            re.match(r"\s*\)\s*\(", self.view[f.whole[1] + 1:f.whole[1] + 20]) is not None)
