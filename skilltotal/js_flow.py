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
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from itertools import islice

Span = tuple[int, int]
# A variable: its name and the scope that declares it.
Variable = tuple[str, Span]

_BRACKET = re.compile(r"[()\[\]{}]")
_CLOSES = {")": "(", "]": "[", "}": "{"}
_WORD = re.compile(r"[A-Za-z_$][\w$]*")
_NAME = r"[A-Za-z_$][\w$]*"
_INK = re.compile(r"\S")
_STOP = re.compile(r"[()\[\]{},;\n]")
_ASSIGN = re.compile(r"(?<![=!<>*/%&^-])(?:\?\?|\|\||\+)?=(?![=>])")
_TARGET = re.compile(rf"({_NAME}(?:\s{{0,8}}\.\s{{0,8}}{_NAME}){{0,6}})\s{{0,40}}$")
_TYPED_TARGET = re.compile(rf"\b(?:const|let|var)\s+({_NAME})\s{{0,8}}[!?]?:[^=;\n]{{1,80}}$")
_DECLARES = re.compile(r"(?<![\w$.])(const|let|var)\s+")
_FUNCTION = re.compile(rf"(?<![\w$.])function\s{{0,8}}\*?\s{{0,8}}({_NAME})?\s{{0,8}}\(")
_METHOD = re.compile(rf"(?<![\w$.])({_NAME})\s{{0,8}}\(")
_ARROW = re.compile(r"=>")
_ARROW_NAME = re.compile(rf"({_NAME})\s{{0,8}}$")
_NAMED_BEFORE = re.compile(rf"({_NAME})\s{{0,8}}(=|:)\s{{0,8}}(?:async\s{{1,8}})?$")
_RETURN = re.compile(r"(?<![\w$.])(?:return|yield)(?![\w$])")
_FOR_OF = re.compile(r"(?<![\w$.])for\s{0,8}(?:await\s{0,8})?\(\s{0,8}(?:const|let|var)\s+")
_OF = re.compile(r"\s+of\s")
_IMPORT = re.compile(r"(?<![\w$.])import\s([^;()\"'`]{1,2000}?)\sfrom(?![\w$])")
_NOT_METHODS = frozenset({
    "if", "for", "while", "switch", "catch", "with", "function", "return", "typeof", "await",
    "new", "super", "do", "else", "in", "of", "void", "delete", "throw", "yield", "case",
})
# Methods that hand what they are called on to the function they are given.
_HANDS_ON = re.compile(r"\.\s{0,8}(then|map|forEach|flatMap|on|once|reduce|finally)\s{0,8}\(")
_COLLECTS = re.compile(
    rf"(?<![\w$.])({_NAME})\s{{0,8}}\.\s{{0,8}}(?:push|unshift|set|add)\s{{0,8}}\(")
_CONTINUES_AFTER = frozenset("=+-*/%&|^<>?:,.([{!~")
_CONTINUES_BEFORE = frozenset(".?:+-*/%&|^=<>,)]")

_MAX_ROUNDS = 12
_MAX_MARKED = 400
# A file with more functions or assignments than this is a large bundle: read this many.
_MAX_FACTS = 60_000
# How far out of nested brackets, or back over a name's declarations, one lookup goes.
_MAX_CLIMB = 400
_MAX_CALLS = 5_000
# The work one file may cost: a unit is about one step of a loop, or this many characters handed
# to a regex or a string method. Real bundles stay under half of it (measured).
_WORK_BASE = 500_000
_WORK_PER_CHAR = 30
_CHARS_PER_UNIT = 8
_WORK_MOST = 16_000_000


class WorkLimit(Exception):
    """The budget of a file ran out: it is built so that following it takes far too long."""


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

    def __post_init__(self) -> None:
        self.end = len(self.view)
        self._whole: Span = (0, self.end)
        self.left = min(_WORK_BASE + _WORK_PER_CHAR * self.end, _WORK_MOST)
        self.exhausted = False
        self._hot: set[str] = set()
        self._pair_brackets()
        words = list(_WORD.finditer(self.view))
        self._word_starts = [m.start() for m in words]
        self._words = [m.group() for m in words]
        self._scopes: dict[str, list[Span]] = {}
        self.functions: list[_Function] = []
        self._find_functions()
        self._declare()
        self._name_functions()
        self._assignments = list(self._find_assignments())
        self._returns = self._find_returns()
        self._members: dict[str, int] = {}
        self._returning: dict[Variable, int] = {}
        self._returning_methods: dict[str, int] = {}
        self._sources: list[int] = []

    def spend(self, steps: int = 1, chars: int = 0) -> None:
        """Take work out of the budget, before it is done."""
        self.left -= steps + chars // _CHARS_PER_UNIT
        if self.left < 0:
            self.exhausted = True
            raise WorkLimit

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

    def _function_around(self, at: int) -> _Function | None:
        best: _Function | None = None
        k = bisect.bisect_right(self._body_starts, at) - 1
        for i in range(k, max(-1, k - _MAX_CLIMB), -1):
            self.spend(4)
            f = self.functions[i]
            if f.body[0] <= at < f.body[1]:
                best = f
                break
        return best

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
        while at < end and len(out) < 64:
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
            if len(names) >= 64:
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
            found.append(_Function(self._params(opened), body, True, (m.start(), body[1]),
                                   method=m.group(1)))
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
                break
        found.sort(key=lambda f: f.body)
        self.functions = found
        self._body_starts = [f.body[0] for f in found]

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
                continue
            if f.method:
                continue
            before = _NAMED_BEFORE.search(self.view, max(0, f.whole[0] - 160), f.whole[0])
            if before is None:
                continue
            if before.group(2) == "=" and self.view[before.start() - 1:before.start()] != ".":
                f.holder = self.variable(before.group(1), before.start())
            else:
                f.method = before.group(1)
        for scopes in self._scopes.values():
            scopes.sort(key=lambda s: (s[0], -s[1]))
        self._by_holder: dict[Variable, list[_Function]] = {}
        self._by_method: dict[str, list[_Function]] = {}
        for f in self.functions:
            if f.holder is not None:
                self._by_holder.setdefault(f.holder, []).append(f)
            elif f.method:
                self._by_method.setdefault(f.method, []).append(f)

    def variable(self, name: str, at: int) -> Variable:
        """The variable ``name`` is at ``at``: the innermost scope around it that declares it."""
        scopes = self._scopes.get(name)
        if not scopes:
            return name, self._whole
        # Scopes nest, so the last one that starts before ``at`` and is still open is innermost.
        k = bisect.bisect_right(scopes, (at, self.end + 1)) - 1
        for i in range(k, max(-1, k - _MAX_CLIMB), -1):
            self.spend(3)
            if scopes[i][1] >= at:
                return name, scopes[i]
        return name, self._whole

    def _find_assignments(self) -> Iterator[tuple[list[Variable], str, Span]]:
        """``(variables, member path, value)`` of each assignment."""
        for k, m in enumerate(_ASSIGN.finditer(self.view)):
            if k >= _MAX_FACTS:
                return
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
            while first and (before[first - 1].isalnum() or before[first - 1] in "_$."):
                first -= 1
            typed = _TYPED_TARGET.search(before) if ":" in before[max(0, first - 80):] and (
                before[max(0, first - 1):first] != "{") else None
            if typed is not None:
                yield [self.variable(typed.group(1), low + typed.start(1))], "", value
                continue
            path = before[first:].lstrip(".")
            if not path or path[0].isdigit():
                continue
            if "." in path:
                yield [], path, value
            else:
                yield [self.variable(path, low + first)], "", value

    def _find_returns(self) -> list[tuple[_Function, Span]]:
        out = [(f, f.body) for f in self.functions if not f.braced]
        for k, m in enumerate(_RETURN.finditer(self.view)):
            if k >= _MAX_FACTS:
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
            self.left = _WORK_BASE  # to look at what runs, with what is marked so far
        self._hot = self._hot_names()

    def _spread(self) -> None:
        calls = [(m.start(1), m.group(1), m.end() - 1) for m in _METHOD.finditer(self.view)
                 if m.group(1) not in _NOT_METHODS]
        members = [(m.start(1), m.group(1), m.end() - 1) for m in re.finditer(
            rf"\.\s{{0,8}}({_NAME})\s{{0,8}}\(", self.view) if m.group(1) in self._by_method]
        holders = {name for name, _ in self._by_holder}
        calls = [c for c in calls if c[1] in holders][:_MAX_FACTS]
        self._handed = [(m.start(), m.end() - 1) for m in islice(
            _HANDS_ON.finditer(self.view), _MAX_CALLS)]
        for _ in range(_MAX_ROUNDS):
            self._hot = self._hot_names()
            before = self._size()
            self._round(calls, members)
            if self._size() == before or self._size() > _MAX_MARKED:
                break

    def _hot_names(self) -> set[str]:
        """The words that may read a marked value: any other word needs no lookup."""
        names = {name for name, _ in (*self.marked, *self._returning)}
        names.update(self._returning_methods)
        return names | {path.rsplit(".", 1)[-1] for path in self._members}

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

    def _round(
        self, calls: list[tuple[int, str, int]], members: list[tuple[int, str, int]]
    ) -> None:
        self.spend(len(self._assignments) + len(self._returns) + len(calls) + len(members))
        for variables, path, value in self._assignments:
            if path and path in self._members or variables and all(
                    v in self.marked for v in variables):
                continue
            origin = self.made_in(*value)
            if origin is None:
                continue
            if path:
                self._members[path] = origin
            for v in variables:
                self.marked.setdefault(v, origin)
        for f, value in self._returns:
            if f.holder in self._returning or f.method in self._returning_methods or not (
                    f.holder or f.method):
                continue
            origin = self.made_in(*value)
            if origin is not None and f.holder is not None:
                self._returning[f.holder] = origin
            elif origin is not None:
                self._returning_methods[f.method] = origin
        for at, name, opened in calls:
            for f in self._by_holder.get(self.variable(name, at), ()):
                self._pass_arguments(f, opened)
        for _, name, opened in members:
            if len(self._by_method[name]) <= 4:
                for f in self._by_method[name]:
                    self._pass_arguments(f, opened)
        # `inflateRaw(blob, (err, out) => ...)`: the callback is given what the call makes.
        for source in self._sources:
            opened = self.view.find("(", source, source + 200)
            if opened >= 0:
                self._hand_to_callbacks(opened, source, skip_first=True)
        for dot, opened in self._handed:
            origin = self.made_in(self.receiver_start(dot), dot)
            if origin is not None:
                self._hand_to_callbacks(opened, origin)
        for m in _FOR_OF.finditer(self.view):
            close = self.closer.get(self.view.find("(", m.start()), self.end)
            self.spend(1, 8 * (close - m.end()))
            of = _OF.search(self.view, m.end(), close)
            if of is not None and (origin := self.made_in(of.end(), close)) is not None:
                for name in self._pattern_names(m.end(), of.start()):
                    self.marked.setdefault(self.variable(name, m.end()), origin)
        for m in _COLLECTS.finditer(self.view):
            opened = m.end() - 1
            origin = self.made_in(opened + 1, self.closer.get(opened, self.end))
            if origin is not None:
                self.marked.setdefault(self.variable(m.group(1), m.start()), origin)

    def _pass_arguments(self, f: _Function, opened: int) -> None:
        for names, span in zip(f.params, self.arguments(opened), strict=False):
            if names and (names[0], f.whole) not in self.marked:
                origin = self.made_in(*span)
                if origin is not None:
                    for name in names:
                        self.marked[name, f.whole] = origin

    def _hand_to_callbacks(self, opened: int, origin: int, *, skip_first: bool = False) -> None:
        for start, end in self.arguments(opened):
            ink = _INK.search(self.view, start, end)
            at = ink.start() if ink is not None else end
            for f in self._functions_from(at):
                params = f.params[1:] if skip_first and len(f.params) > 1 else f.params
                for names in params:
                    for name in names:
                        self.marked.setdefault((name, f.whole), origin)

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
        """The source a value read in ``start``..``end`` was made at, or None. What a function
        written there does in braces is not what the expression is worth, except a promise's."""
        view = self.view
        k = bisect.bisect_left(self._sources, start)
        while k < len(self._sources) and self._sources[k] < end:
            self.spend()
            if not self._in_nested_body(self._sources[k], start) and not (
                    skip and skip(self._sources[k])):
                return self._sources[k]
            k += 1
        if not self._hot:
            return None
        for k in range(bisect.bisect_left(self._word_starts, start),
                       bisect.bisect_left(self._word_starts, end)):
            word, at = self._words[k], self._word_starts[k]
            self.spend()
            if word not in self._hot:
                continue
            self.spend(8)
            after = view[at + len(word):at + len(word) + 12].lstrip()[:1]
            member = view[max(0, at - 8):at].rstrip()[-1:] == "."
            origin: int | None = None
            if member:
                if view[max(0, at - 8):at].rstrip().endswith("..."):
                    member = False
                elif after == "(":
                    origin = self._returning_methods.get(word)
                elif self._members:
                    low = max(start, at - 120)
                    path = _TARGET.search(view[low:at + len(word)])
                    if path is not None:
                        origin = self._members.get(re.sub(r"\s+", "", path.group(1)))
            if not member:
                if after == ":" and view[max(0, at - 40):at].rstrip()[-1:] in ("{", ","):
                    continue  # a property key
                v = self.variable(word, at)
                origin = self.marked.get(v)
                if origin is None and after == "(":
                    origin = self._returning.get(v)
            if origin is not None and not self._in_nested_body(at, start) and not (
                    skip and skip(at)):
                return origin
        return None

    def _in_nested_body(self, at: int, start: int) -> bool:
        """Whether ``at`` is in the braces of a function that begins at or after ``start``."""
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
