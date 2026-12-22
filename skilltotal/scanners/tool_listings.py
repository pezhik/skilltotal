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
_JS_ID = r"(?<![\w$])[^\W\d][\w$]*|(?<![\w$])\$[\w$]*"
# The tokens that decide what a list is bound to. Read in the code view of a file (comments and
# the text of strings are blank). `decl` tells a new declaration from the last name of a type
# annotation: `const items =` against `const tools: Tool =`.
_JS_TOKEN = re.compile(
    r"(?P<open>[\[({])|(?P<close>[\])}])|(?P<end>;)|\.\.\.\s*(?P<spread>" + _JS_ID + r")?|"
    r"(?P<quote>[\"'])[^\"'\n]*(?P=quote)\s*:|"
    r"(?P<decl>\b(?:const|let|var|static|readonly|public|private|protected)\s+|^[ \t]*|,\s*)?"
    r"(?P<id>" + _JS_ID + r")"
    r"(?:\s*\??\.\s*(?P<push>(?:push|unshift)\s*\()|\s*(?P<set>=)(?![=>])|\s*(?:[?!]\s*)?(?P<key>:))|"
    r"(?<![=!])(?P<eq>=)(?![=>])",
    re.MULTILINE,
)
_JS_VALUE_NAME = re.compile(r"\s*([^\W\d][\w$]*|\$[\w$]*)")


class _Frame:
    """An open bracket: what its value is bound to, and the declaration being read inside it."""

    __slots__ = ("char", "names", "in_result", "pending")

    def __init__(self, char: str, names: frozenset[str] = frozenset(), in_result: bool = False):
        self.char = char
        self.names = names
        self.in_result = in_result  # the value of a key `result`: a JSON-RPC response
        self.pending = ""


def js_listed(text: str, view: str, colons: list[int], serves_mcp: bool) -> list[int]:
    """The indexes of those ``colons`` (sorted offsets of the ``:`` after a ``name`` key) whose
    object is directly an entry of a tool listing: an array bound to ``tools`` or to a name that
    stands for it, or the arguments of a ``push`` to one. In a file that serves no MCP only the
    ``tools`` of a tools/list ``result`` counts."""
    stack = [_Frame("")]
    edges: dict[str, set[str]] = {}
    entries: list[tuple[int, frozenset[str]]] = []
    listed: list[int] = []
    k = 0

    def place(index: int) -> None:
        if len(stack) < 3 or stack[-1].char != "{" or stack[-2].char == "{":
            return
        holder = stack[-2]
        if stack[-3].in_result and "tools" in holder.names:
            listed.append(index)
        elif serves_mcp and holder.names:
            entries.append((index, holder.names))

    names: frozenset[str] = frozenset()  # what a value that starts at `value_at` is bound to
    key, value_at = "", 0
    for m in _JS_TOKEN.finditer(view):
        while k < len(colons) and colons[k] < m.end():
            place(k)
            k += 1
        if k == len(colons) and not entries:
            break  # nothing left to place, and nothing that waits for a name
        top = stack[-1]
        if m["open"]:
            bound = not view[value_at : m.start()].strip()
            stack.append(_Frame(m["open"], names if bound else frozenset(),
                                bound and key == "result"))
        elif m["close"]:
            if len(stack) > 1:
                stack.pop()
        elif m["end"]:
            top.pending = ""
        names, key, value_at = frozenset(), "", m.end()
        if m["push"]:
            stack.append(_Frame("(", frozenset({m["id"]})))
        elif m["quote"] or m["key"]:
            key = m["id"] or text[m.start() + 1 : view.index(m["quote"], m.start() + 1)]
            if key in _LISTING_NAMES:
                names = frozenset({key})
            if m["id"] and (m["decl"] is not None or not top.pending):
                top.pending = key
        elif m["set"] or m["eq"]:
            of = {m["id"]} if m["id"] else set()
            if m["decl"] is None and top.pending:
                of.add(top.pending)
            names, top.pending = frozenset(of), ""
        elif m["spread"] or m[0].startswith("..."):
            if top.char in ("[", "("):
                names = top.names  # `[...defs]`, `push(...[...])`: entries of the same list
        if names:
            value = m["spread"] or (
                (v := _JS_VALUE_NAME.match(view, m.end())) and v[1])
            if value:
                for name in names:
                    edges.setdefault(name, set()).add(value)
    while k < len(colons):
        place(k)
        k += 1
    if entries:
        found = _reachable(edges, _LISTING_NAMES)
        listed += [index for index, holder in entries if not found.isdisjoint(holder)]
    return sorted(listed)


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
            elif called in ("append", "extend", "insert") and isinstance(node.func, ast.Attribute):
                self.bind(_last_name(node.func.value), node.args[-1] if node.args else None)
            elif called == "add_request_handler" and len(node.args) > 1 \
                    and _literal_text(node.args[0]) == "tools/list":
                self.edges.setdefault("tools", set()).add(_last_name(node.args[-1]) + "()")


def python_listed(f: IndexedFile) -> list[tuple[str, ast.expr]]:
    """``(name, literal)`` of each tool in the listings of a Python file that serves MCP, the name
    decoded. A listing is what is bound to ``tools`` (a variable, an attribute, a key, an
    argument), or what the handler of ``list_tools`` returns."""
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
    out = [(name, literal) for holder, literal in listings.entries
           if holder in found and (name := _literal_text(literal)) is not None]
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
