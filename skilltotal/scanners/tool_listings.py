"""Which objects in the source of an MCP server are entries of its tool listing.

A server hands its client a list of tools under the key ``tools``. The source may write that list
in place, bind it to a name first (``const defs = [...]``, later ``{ tools: defs }``), or add to it
entry by entry. Both readers here work the same way, in one pass over the file: note which name or
key each list is bound to and which names stand for which others, then follow the names back from
``tools``. Names are followed by spelling, whatever scope they are in. Nothing of the file is run.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable

from skilltotal.file_index import IndexedFile

_LISTING_NAMES = frozenset({"tools", "TOOLS"})


def _reachable(edges: dict[str, set[str]], start: Iterable[str]) -> set[str]:
    """The names that stand for a tool listing: ``start`` and all they are made from."""
    found = set(start)
    todo = list(found)
    while todo:
        for name in edges.get(todo.pop(), ()):
            if name not in found:
                found.add(name)
                todo.append(name)
    return found


# --- JavaScript and TypeScript --------------------------------------------------------------------
_JS_ID = r"(?:(?<![\w$])[^\W\d][\w$]*|(?<![\w$])\$[\w$]*)"
# The tokens that decide what a list is bound to. Read in the code view of a file (comments and
# the text of strings are blank). `decl` tells a new declaration from the last name of a type
# annotation: `const items =` against `const tools: Tool =`. `item` is a name that is a whole
# element of a list or a whole argument.
_JS_TOKEN = re.compile(
    r"(?P<open>[\[({])|(?P<close>[\])}])|(?P<end>;)|(?P<spread>\.\.\.)|(?P<arrow>=>)|"
    r"(?P<return>(?<![\w$.])return(?![\w$]))|"
    r"(?P<quote>[\"'])[^\"'\n]*(?P=quote)\s*:|"
    r"(?P<decl>\b(?:const|let|var|static|readonly|public|private|protected)\s+|^[ \t]*|,\s*)?"
    r"(?!return(?![\w$]))(?P<id>" + _JS_ID + r")"
    r"(?:\s*\??\.\s*(?P<push>(?:push|unshift)\s*\()|\s*(?P<call>\()|\s*(?P<set>=)(?![=>])|"
    r"\s*(?:[?!]\s*)?(?P<key>:)|(?P<item>)(?=\s*[,\])]))|"
    r"(?<![=!])(?P<eq>=)(?![=>])",
    re.MULTILINE,
)
# The names a value starts with: `defs`, `defs.map(...)`, `this.registry.list()`.
_JS_VALUE = re.compile(
    r"\s*(?:(?:await|new)\s+)?(" + _JS_ID + r"(?:\s*\??\.\s*" + _JS_ID + r"){0,8})")
_JS_NAME = re.compile(_JS_ID)
# What stands between the start of a value and the name of the function it calls.
_JS_CALLEE_OWNER = re.compile(r"\s*(?:(?:await|new)\s+)?(?:[\w$]+\s*\??\.\s*)*")
# What stands between the parameters of a function and its body: nothing, or the return type.
_JS_BEFORE_BODY = re.compile(r"\s*(?::[^,;=(]*[\w$\]>}]\s*)?")
_JS_BODY_REACH = 300
_JS_BLOCKS = frozenset({"if", "for", "while", "switch", "catch", "with"})
_NONE: frozenset[str] = frozenset()


class _Frame:
    """An open bracket: what its value is bound to, and the declaration being read inside it."""

    __slots__ = ("char", "names", "in_result", "wraps", "function", "pending", "last", "callee",
                 "called_to")

    def __init__(self, char: str, names: frozenset[str] = _NONE, function: frozenset[str] = _NONE,
                 *, in_result: bool = False, wraps: bool = False):
        self.char = char
        self.names = names
        self.function = function  # the names of the function the bracket is in
        self.in_result = in_result  # the value of a key `result`: a JSON-RPC response
        self.wraps = wraps  # the arguments of a call that makes the value: `Object.freeze([...])`
        self.pending = ""  # the name whose type annotation is being read
        self.last = _NONE  # the name last given a value, for the function that follows
        self.callee, self.called_to = "", -1  # the last `name(...)`, and where it ended


def _object(name: str) -> str:
    """The name for an object bound to ``name``, apart from a list of that name."""
    return name + "{}"


def js_listed(text: str, view: str, colons: list[int], serves_mcp: bool) -> list[int]:
    """The indexes of those ``colons`` (sorted offsets of the ``:`` after a ``name`` key) whose
    object is an entry of a tool listing: an array bound to ``tools`` or to a name that stands for
    it (a variable, or a function that returns it), or the arguments of a ``push`` to one. The
    object stands there itself or by its own name. In a file that serves no MCP only the
    ``tools`` of a tools/list ``result`` counts."""
    stack = [_Frame("")]
    edges: dict[str, set[str]] = {}
    entries: list[tuple[int, frozenset[str]]] = []
    listed: list[int] = []
    k = 0

    def place(index: int) -> None:
        if stack[-1].char != "{":
            return
        own, holder = stack[-1], stack[-2]
        if len(stack) > 2 and stack[-3].in_result and holder.char == "[" \
                and "tools" in holder.names:
            listed.append(index)
        elif serves_mcp:
            if own.names:
                entries.append((index, frozenset(map(_object, own.names))))
            if holder.names and holder.char != "{":
                entries.append((index, frozenset(map(_object, holder.names)) if holder.wraps
                                else holder.names))

    names = _NONE  # what a value that starts at `value_at` is bound to
    key, value_at, arrow = "", 0, False
    for m in _JS_TOKEN.finditer(view):
        while k < len(colons) and colons[k] < m.end():
            place(k)
            k += 1
        if k == len(colons) and not entries:
            break  # nothing left to place, and nothing that waits for a name
        top, was, was_key, was_arrow = stack[-1], names, key, arrow
        names, key, arrow = _NONE, "", False
        name = m["id"]
        if m["open"]:
            char, at = m["open"], m.start()
            bound = not view[value_at:at].strip()
            opened = _Frame(char, was if bound else _NONE, top.function,
                            in_result=bound and was_key == "result")
            if char == "(":
                opened.wraps = bool(opened.names)
                names = opened.names  # `([...])`
                top.callee = ""
            elif char == "[":
                if top.wraps:
                    opened.names = top.names
            elif bound and was_arrow:  # `const build = () => {`
                opened.names, opened.function = _NONE, was
            elif top.callee:
                near = at - top.called_to <= _JS_BODY_REACH
                if near and _JS_BEFORE_BODY.fullmatch(view, top.called_to, at):
                    if top.callee == "function":  # `const build = function () {`
                        opened.function = top.last
                    elif top.callee not in _JS_BLOCKS:
                        opened.function = frozenset({top.callee})
                    top.callee = ""
                elif not near:
                    top.callee = ""
            stack.append(opened)
        elif m["close"]:
            if len(stack) > 1 and stack.pop().char == "(":
                stack[-1].called_to = m.end()
        elif m["end"]:
            top.pending, top.last, top.callee = "", _NONE, ""
        elif m["spread"]:
            if top.char in ("[", "("):
                names = top.names  # `[...defs]`, `push(...[...])`: entries of the same list
        elif m["arrow"]:
            names, arrow = top.last, True
        elif m["return"]:
            names = top.function
        elif m["push"]:
            stack.append(_Frame("(", frozenset({name}), top.function))
        elif m["call"]:
            makes = was and _JS_CALLEE_OWNER.fullmatch(view, value_at, m.start("id"))
            top.callee = name
            stack.append(_Frame("(", was if makes else _NONE, top.function, wraps=bool(makes)))
        elif m["item"] is not None:
            if top.char in ("[", "("):
                for holder in top.names:
                    edges.setdefault(holder, set()).add(name if top.wraps else _object(name))
        elif m["quote"] or m["key"]:
            key = name or text[m.start() + 1 : view.index(m["quote"], m.start() + 1)]
            if key in _LISTING_NAMES:
                names = frozenset({key})
            top.last = frozenset({key})
            if name and (m["decl"] is not None or not top.pending):
                top.pending = name
        else:  # `name =`, or the `=` after a type annotation
            of = {name} if name else set()
            if m["decl"] is None and top.pending:
                of.add(top.pending)
            names = top.last = frozenset(of)
            top.pending = ""
        value_at = m.end()
        if names and (value := _JS_VALUE.match(view, value_at)):
            made_from = _JS_NAME.findall(value[1])
            for holder in names:
                edges.setdefault(holder, set()).update(made_from)
    while k < len(colons):
        place(k)
        k += 1
    if entries:
        found = _reachable(edges, _LISTING_NAMES)
        listed += [index for index, holder in entries if not found.isdisjoint(holder)]
    return sorted(set(listed))


# --- Python ---------------------------------------------------------------------------------------
def _literal_text(node: ast.expr | None) -> str | None:
    """The text of a string literal, or of an f-string without a substitution."""
    if isinstance(node, ast.JoinedStr):
        parts = [_literal_text(part) for part in node.values]
        return None if None in parts else "".join(parts)  # type: ignore[arg-type]
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _last_name(node: ast.expr) -> str:
    """``tools`` for ``tools``, ``self.tools`` and ``x["tools"]``."""
    if isinstance(node, ast.Subscript):
        return _literal_text(node.slice) or ""
    return node.id if isinstance(node, ast.Name) else getattr(node, "attr", "")


def _keyword(node: ast.Call, name: str) -> ast.expr | None:
    return next((k.value for k in node.keywords if k.arg == name), None)


class _PythonListings:
    def __init__(self) -> None:
        self.edges: dict[str, set[str]] = {}
        self.entries: list[tuple[str, ast.expr]] = []  # (the list's name, a tool's name)
        self.constants: dict[str, list[ast.expr]] = {}  # strings bound to a name

    def bind(self, holder: str, value: ast.expr | None) -> None:
        """Note what the list ``holder`` is made from: tools written in place, other names, and
        the results of functions (``build()`` is the name for what ``def build`` returns)."""
        todo = [value] if holder else []
        while todo:
            e = todo.pop()
            if isinstance(e, (ast.List, ast.Tuple)):
                todo += e.elts
            elif isinstance(e, (ast.Starred, ast.Await, ast.NamedExpr)):
                todo.append(e.value)
            elif isinstance(e, ast.BinOp) and isinstance(e.op, ast.Add):
                todo += (e.left, e.right)
            elif isinstance(e, (ast.ListComp, ast.GeneratorExp)):
                todo += (e.elt, e.generators[0].iter)
            elif isinstance(e, (ast.Name, ast.Attribute)):
                self.edges.setdefault(holder, set()).add(_last_name(e))
            elif isinstance(e, ast.Dict):
                self.entries += [(holder, v) for k, v in zip(e.keys, e.values, strict=True)
                                 if _literal_text(k) == "name"]
            elif isinstance(e, ast.Call):
                called = _last_name(e.func)
                if called == "dict" and (name := _keyword(e, "name")) is not None:
                    self.entries.append((holder, name))
                elif called in ("list", "tuple", "sorted"):
                    todo += e.args[:1]
                else:
                    self.edges.setdefault(holder, set()).add(called + "()")

    def visit(self, node: ast.AST, function: str) -> None:
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            first, *others = node.targets if isinstance(node, ast.Assign) else [node.target]
            self.bind(_last_name(first), node.value)
            if isinstance(first, ast.Name) and _literal_text(node.value) is not None:
                self.constants.setdefault(first.id, []).append(node.value)
            for other in others:  # `a = b = [...]`
                self.edges.setdefault(_last_name(other), set()).add(_last_name(first))
        elif isinstance(node, ast.AugAssign):
            self.bind(_last_name(node.target), node.value)
        elif isinstance(node, ast.Return) and function:
            self.bind(function + "()", node.value)
        elif isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values, strict=True):
                if _literal_text(k) == "tools":
                    self.bind("tools", v)
        elif isinstance(node, ast.Call):
            self.bind("tools", _keyword(node, "tools"))
            called = _last_name(node.func)
            if called == "Tool" and (name := _keyword(node, "name")) is not None:
                self.entries.append(("tools", name))  # the SDK's type is a tool wherever it stands
            elif called in ("tool", "registerTool") and isinstance(node.func, ast.Attribute):
                registered = _keyword(node, "name") or (node.args[0] if node.args else None)
                if registered is not None:  # `@mcp.tool(name=...)`
                    self.entries.append(("tools", registered))
            elif called in ("append", "extend", "insert") and isinstance(node.func, ast.Attribute):
                self.bind(_last_name(node.func.value), node.args[-1] if node.args else None)
            elif called == "add_request_handler" and len(node.args) > 1 \
                    and _literal_text(node.args[0]) == "tools/list":
                self.edges.setdefault("tools", set()).add(_last_name(node.args[-1]) + "()")


def python_listed(f: IndexedFile) -> list[tuple[str, ast.expr]]:
    """``(name, literal)`` of each tool in the listings of a Python file that serves MCP, the name
    decoded and read through a constant (``name=READ_NAME``). A listing is what is bound to
    ``tools`` (a variable, an attribute, a key, an argument), or what the handler of
    ``list_tools`` returns; a tool registered by ``@mcp.tool(...)`` counts too."""
    try:
        tree = ast.parse(f.text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    listings = _PythonListings()
    start = {*_LISTING_NAMES, "list_tools()"}
    todo: list[tuple[ast.AST, str]] = [(tree, "")]
    while todo:
        node, function = todo.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            function = node.name
            if any(_last_name(d.func if isinstance(d, ast.Call) else d) == "list_tools"
                   for d in node.decorator_list):
                start.add(function + "()")
        elif isinstance(node, ast.Lambda):
            function = ""
        listings.visit(node, function)
        todo += [(child, function) for child in ast.iter_child_nodes(node)]
    found = _reachable(listings.edges, start)
    literals = [literal for holder, literal in listings.entries if holder in found]
    for constant in {literal.id for literal in literals if isinstance(literal, ast.Name)}:
        literals += listings.constants.get(constant, ())
    out = [(name, literal) for literal in literals
           if (name := _literal_text(literal)) is not None]
    return sorted(out, key=lambda entry: (entry[1].lineno, entry[1].col_offset))


def literal_span(f: IndexedFile, node: ast.expr) -> tuple[int, int]:
    """The offsets of ``node`` in ``f``: the parser counts a column in UTF-8 bytes."""
    lines = f._line_starts

    def offset(line: int, column: int) -> int:
        at = lines[min(line, len(lines)) - 1]
        before = f.text[at : at + column].encode("utf-8", "replace")[:column]
        return at + len(before.decode("utf-8", "ignore"))

    return (offset(node.lineno, node.col_offset),
            offset(node.end_lineno or node.lineno, node.end_col_offset or 0))
