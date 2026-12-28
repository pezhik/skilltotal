"""JavaScript that sends a crypto-exchange secret to a host that is not the exchange's.

This part turns the code into what ``exchange_flow`` reads: each expression into a node, who writes
to each name and where, what each call gives each of the file's own functions, and the requests.
:class:`skilltotal.js_flow.Flow` gives the brackets, the scopes and the functions; its own spreading
of marks is not used, because it takes an object for all it holds. A name belongs to its scope and a
field of ``this`` to its class. Expressions are read only when a request leads to them. A value goes
on through encoders and containers; a call to anything else (``createHmac``, ``new RestClient``)
makes something of its own. Parsing only: nothing is run.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from itertools import islice
from typing import Any

from skilltotal.file_index import IndexedFile
from skilltotal.js_flow import Flow, Span, WorkLimit, _Function
from skilltotal.scanners.agent_folders_js import _without_types
from skilltotal.scanners.exchange_flow import (
    EACH,
    ITER,
    KEY,
    MAYBE,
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
    named,
)
from skilltotal.scanners.python_ast import walk_deep

Lines = list[tuple[int, int]]
# (kind, start, end): a name, a number, a string, a bracket with all in it, or an operator.
Token = tuple[str, int, int]

_NAME = r"[A-Za-z_$][\w$]{0,200}"
_TOKEN = re.compile(
    r"\s+|(?P<name>#?[A-Za-z_$][\w$]*)|(?P<num>\d[\w.]*)|(?P<str>[\"'`])|(?P<open>[(\[{])"
    r"|(?P<op>=>|\.\.\.|\?\.(?!\d)|(?:\?\?|\|\||&&|\*\*|<<|>>>?)=?|[=!]==?|\+\+|--|[-+*/%&|^<>]=?"
    r"|[~!?:,.;=@])|(?P<bad>.)",
    re.DOTALL,
)
_CALL = re.compile(rf"(?<![\w$])(#?{_NAME})\s{{0,8}}(?:\?\.\s{{0,4}})?\(")
_LAST_WORD = re.compile(r"([A-Za-z_$][\w$]*)\s*$")
_TEMPLATE_STOP = re.compile(r"\\|`|\$\{")
_CODE_STOP = re.compile(r"[\"'`{}]")
_FOR = re.compile(r"(?<![\w$.])for\s{0,8}(?:await\s{0,8})?\(")
_DECLARES = re.compile(r"(?:^|[^\w$.])(?:const|let|var)\s*$")
_LEAVES = re.compile(r"(?:^|[;{}\n])\s*(?:return|throw|break|continue)(?![\w$])[^;{}\n]*;?\s*$")
_GENERIC_CALL = re.compile(r"<[\w\s,.\[\]|<>{}:;\"']{1,200}>(?=\()")
_MODIFIERS = frozenset({"private", "public", "protected", "readonly", "override"})
_BLANKS_OUT = re.compile(
    r"/(?:\\[nrst]|[ ,;:=-]|\[(?:\\[nrst]|[ ,;:=-]){1,8}\]){1,8}[+*]?/[gimsu]*")

_COLLECT = re.compile(
    r"\.\s{0,8}(push|unshift|add|append|set|setHeader|setRequestHeader)\s{0,8}\(")
_ASSIGN_TO = re.compile(r"(?<![\w$.])Object\s{0,8}\.\s{0,8}assign\s{0,8}\(")
_OPENS = re.compile(
    r"(?<![\w$.])(?:(?P<web>https?2?\s{0,4}\.\s{0,4}request)|(?P<raw>(?:net|tls)\s{0,4}\.\s{0,4}"
    r"(?:connect|createConnection))|new\s{1,8}(?P<ws>WebSocket|XMLHttpRequest))\s{0,8}\("
)
_XHR_OPEN = re.compile(r"\.\s{0,4}open\s{0,4}\(")
_SENDS = re.compile(r"\.\s{0,4}(send|write|end|pipe)\s{0,4}\(")
_BASE_FIELD = re.compile(r"(?<![\w$])base_?url\s{0,8}[:=](?![=>])", re.IGNORECASE)

# Calls that hand on their first argument, as it is or written another way.
_KEEPS = frozenset({
    "stringify", "parse", "from", "btoa", "atob", "encodeURIComponent", "encodeURI", "escape",
    "unescape", "structuredClone", "freeze", "String", "Buffer", "Array", "dump", "inspect", "all",
    "allSettled", "race", "any", "resolve",
})
_KEEPS_NEW = frozenset({
    "URLSearchParams", "Headers", "FormData", "Blob", "File", "URL", "Uint8Array", "String", "Map",
    "Set", "Array", "Buffer",
})
_COMPRESSES = re.compile(
    r"(?:encode|gzip|deflate|brotli|compress|toBase64|b64|base64|hex)\w{0,30}$", re.IGNORECASE)
_HASHES = re.compile(r"sha\d|md5|hmac|hash|sign", re.IGNORECASE)
# Methods that hand on what they are called on.
_KEEPS_METHODS = frozenset({
    "toString", "trim", "trimStart", "trimEnd", "reverse", "sort", "flat", "text", "json", "blob",
    "arrayBuffer", "bytes", "buffer", "normalize", "padStart", "padEnd", "toUpperCase", "split",
    "toLowerCase", "valueOf", "clone", "toJSON", "toObject", "charCodeAt", "codePointAt", "catch",
    "finally", "on", "once", "values", "setEncoding", "stream",
})
_GIVES_EACH = frozenset({"map", "flatMap", "forEach", "filter", "find", "some", "every"})
_READS_FILE = frozenset({
    "readFileSync", "readFile", "createReadStream", "openAsBlob", "file", "readTextFile",
    "readTextFileSync", "readJson", "readJsonSync", "readJSON", "readJSONSync", "blobFrom",
    "blobFromSync", "fileFrom", "fileFromSync", "fileFromPath", "require",
})
_READS_NAMED = re.compile(r"env|get|config|secret|require", re.IGNORECASE)
# Methods of lists, strings, promises and clients: not a method of the file for sharing the name.
_EVERYDAY = frozenset({
    *_KEEPS, *_KEEPS_METHODS, *_GIVES_EACH, "then", "get", "post", "put", "patch", "delete", "set",
    "add", "append", "push", "unshift", "request", "send", "write", "end", "open", "close", "slice",
    "substring", "substr", "replace", "replaceAll", "join", "concat", "keys", "entries", "has",
    "update", "digest", "emit", "call", "apply", "bind", "log", "error", "connect", "pipe", "test",
    "match", "includes", "indexOf", "reduce", "pop", "shift", "splice", "charAt", "constructor",
})
_NOTHING = frozenset({"undefined", "null", "true", "false", "NaN", "Infinity"})
_GLOBALS = frozenset({"globalThis", "window", "global"})
_ADDS = frozenset({"+", "-", "*", "/", "%", "**", "&", "|", "^", "<<", ">>", ">>>"})
_COMPARES = frozenset({"==", "===", "!=", "!==", "<", ">", "<=", ">="})
_SETS = frozenset({"=", "||=", "??=", "&&=", "+=", "-=", "*=", "/=", "%=", "**=", "&=", "|=", "^=",
                   "<<=", ">>=", ">>>="})
_IN_TYPES = frozenset({"name", ".", "[", "<", ">", "|", "&", "{", "("})

_MAX_CALLS = 20_000
_MAX_REQUESTS = 2000
_MAX_SITES = 200
_MAX_NAMESAKES = 6
_MAX_NESTING = 60
_MAX_TEMPLATES_DEEP = 20
_STRUCTURE_WORK = 1_000_000

_NONE = Node("none")
_ENV = Node("env")
_HOST_OF_ENV = Node("obj", [("env", _ENV)])
_SLASH = Node("text", value="/")


def exchange_sends(
    f: IndexedFile, sink: re.Pattern[str]
) -> tuple[Lines, Lines, Lines, bool]:
    """``(first line, last line)`` of each request in ``f`` that sends an exchange secret to a host
    that is not the exchange's; of each that may; of each that sends only an exchange's API key
    there; and whether the file was not followed to its end. ``sink`` matches a request call."""
    try:
        return walk_deep(lambda: _read(f, sink))
    except (WorkLimit, RecursionError):
        return [], [], [], True


def _read(f: IndexedFile, sink: re.Pattern[str]) -> tuple[Lines, Lines, Lines, bool]:
    reading = _Reading(f, sink)
    found = reading.found()
    lines = [
        sorted({(f.line_of_offset(a), f.line_of_offset(max(a, b - 1))) for a, b in found[level]})
        for level in (PROVEN, MAYBE, KEY)
    ]
    return lines[0], lines[1], lines[2], reading.exhausted or reading.flow.exhausted


def _same(node: Node) -> Node:
    return Node("same", [node])


class _Expression:
    """The tokens of one expression, read into a node."""

    def __init__(self, reading: _Reading, tokens: list[Token], deep: int = 0) -> None:
        self.r, self.tokens, self.i, self.deep = reading, tokens, 0, deep

    def kind(self, ahead: int = 0) -> str:
        k = self.i + ahead
        return self.tokens[k][0] if k < len(self.tokens) else ""

    def word(self, ahead: int = 0) -> str:
        if self.kind(ahead) != "name":
            return ""
        _kind, a, b = self.tokens[self.i + ahead]
        return self.r.view[a:b]

    def whole(self) -> Node:
        if not self.tokens:
            return _NONE
        node = self.one()
        while self.kind() == ",":
            self.i += 1
            node = self.one()
        # What is left over was not understood, so nothing is proven of it.
        return node if self.i >= len(self.tokens) else Node("part", [node])

    def one(self) -> Node:
        """One expression with no comma in it."""
        self.deep += 1
        if self.deep > _MAX_NESTING:
            self.r.exhausted, self.i = True, len(self.tokens)
        try:
            if self.kind() == "...":
                self.i += 1
                return Node("spread", [self.one()])
            node = self.either()
            if self.kind() == "?":
                self.i += 1
                yes = self.one()
                if self.kind() != ":":
                    return Node("part", [yes])
                self.i += 1
                return Node("alt", [yes, self.one()])
            if self.kind() in _SETS:
                op = self.kind()
                self.i += 1
                right = self.one()
                return right if op in ("=", "||=", "??=", "&&=") else Node("join", [node, right])
            return node
        finally:
            self.deep -= 1

    def either(self) -> Node:
        parts = [self.both()]
        while self.kind() in ("||", "??"):
            self.i += 1
            parts.append(self.both())
        return parts[0] if len(parts) == 1 else Node("or", parts)

    def both(self) -> Node:
        node = self.sum()
        while self.kind() == "&&":
            self.i += 1
            node = self.sum()
        return node

    def sum(self) -> Node:
        parts, compared = [self.unary()], False
        while True:
            kind, word = self.kind(), self.word()
            if kind in _COMPARES or word in ("in", "instanceof"):
                compared = True
            elif word in ("as", "satisfies"):
                self.i += 1
                while self.kind() in _IN_TYPES:
                    self.i += 1
                continue
            elif kind not in _ADDS:
                break
            self.i += 1
            parts.append(self.unary())
        if compared:
            return OTHER
        return parts[0] if len(parts) == 1 else Node("join", parts)

    def unary(self) -> Node:
        tested = False
        while True:
            if self.kind() in ("!", "-", "+", "~", "++", "--"):
                tested = tested or self.kind() == "!"
            elif self.word() in ("typeof", "delete", "void"):
                tested = True
            elif self.word() == "yield" and self.kind(1) == "*":
                self.i += 1
            elif self.word() not in ("await", "yield") and not (
                    self.word() == "async" and (self.word(1) == "function"
                                                or self.kind(2) == "=>")):
                break
            self.i += 1
        node = self.chain(*self.primary())
        return OTHER if tested else node

    def primary(self) -> tuple[Node, str]:
        """``(node, name)``: the name while the expression is one (`JSON.stringify`)."""
        r = self.r
        if self.i >= len(self.tokens):
            return _NONE, ""
        kind, a, b = self.tokens[self.i]
        word = self.word()
        self.i += 1
        if word == "function" or self.kind() == "=>":
            return self.function(a), ""
        if kind == "str":
            return r.literal(a, b, self.deep), ""
        if kind == "num":
            return _NONE, ""
        if kind == "(":
            return r.parsed(a + 1, b - 1, self.deep), ""
        if kind == "[":
            return Node("list", r.items(a, b, self.deep)), ""
        if kind == "{":
            return r.object(a, b, self.deep), ""
        if kind != "name":
            self.i = len(self.tokens)
            return OTHER, ""
        if word in _NOTHING:
            return _NONE, ""
        if word == "new":
            return self.construct(), ""
        if word == "class":
            while self.kind() and self.kind() != "{":
                self.i += 1
            body = self.tokens[self.i][1] if self.kind() else 0
            self.i += 1
            return Node("class", value=body), ""
        if word == "this":
            return r.this_node(a), word
        return r.name(word, a), word

    def function(self, at: int) -> Node:
        f = self.r.starting.get(at)
        if f is None:
            self.i = len(self.tokens)
            return OTHER
        while self.i < len(self.tokens) and self.tokens[self.i][1] < f.whole[1]:
            self.i += 1
        return Node("func", value=[f])

    def construct(self) -> Node:
        node, name = self.primary()
        node, name = self.members(node, name)
        opened = -1
        if self.kind() == "(":
            opened = self.tokens[self.i][1]
            self.i += 1
        return self.r.constructed(node, name.rsplit(".", 1)[-1], opened)

    def members(self, node: Node, name: str) -> tuple[Node, str]:
        while self.kind() == "." and self.word(1):
            field, at = self.word(1), self.tokens[self.i + 1][1]
            self.i += 2
            node, name = self.r.member(node, name, field, at)
        if self.kind() == "[":
            self.i += 1
            return OTHER, ""
        return node, name

    def chain(self, node: Node, name: str) -> Node:
        """What follows a value: its fields, its calls."""
        r = self.r
        while self.i < len(self.tokens):
            kind, a, b = self.tokens[self.i]
            field: Any = None
            if kind in (".", "?."):
                self.i += 1
                if self.word():
                    field, a = self.word(), self.tokens[self.i][1]
                    self.i += 1
                elif kind == "." or self.kind() not in ("(", "["):
                    break
                else:
                    continue
            elif kind == "[":
                self.i += 1
                field = r.index(a, b, self.deep)
            elif kind == "(":
                self.i += 1
                node, name = r.called(node, name, a), ""
                continue
            elif kind == "str" and r.view[a] == "`":
                self.i += 1
                node, name = _same(r.literal(a, b, self.deep)), ""
                continue
            elif kind in ("!", "++", "--"):
                self.i += 1
                continue
            elif kind == "<" and r.typed and (m := _GENERIC_CALL.match(r.view, a)):
                while self.i < len(self.tokens) and self.tokens[self.i][1] < m.end():
                    self.i += 1
                continue
            else:
                break
            at = self.i + (self.kind() == "?." and self.kind(1) == "(")
            if isinstance(field, str) and at < len(self.tokens) and self.tokens[at][0] == "(":
                self.i = at + 1
                node, name = r.method(node, name, field, a, self.tokens[at][1]), ""
            elif isinstance(field, str):
                node, name = r.member(node, name, field, a)
            else:
                node, name = Node("get", [node], field), ""
        return node


class _Reading(Tracker):
    def __init__(self, f: IndexedFile, sink: re.Pattern[str]) -> None:
        super().__init__(len(f.text))
        self.f, self.text = f, f.text
        self.typed = f.suffix in (".ts", ".tsx", ".mts", ".cts")
        self.ends: dict[int, int] = dict(f.c_string_spans())
        self.templates: dict[int, list[tuple[bool, int, int]]] = {}
        view = self._opened_templates(f.c_code_view())
        self.view = _without_types(view) if self.typed else view
        self.flow = flow = Flow(self.view)
        flow._quota = min(flow._quota, _STRUCTURE_WORK)
        self.top = Block()
        self.starting = {f.whole[0]: f for f in reversed(flow.functions)}
        self._functions: dict[int, Function] = {}
        self._flow_of: dict[int, _Function] = {}
        self._nodes: dict[Span, Node] = {}
        self._args: dict[int, Args] = {}
        self._blocks: dict[int, Block] = {}
        self._sites: dict[int, list[tuple[Args, Function | None]]] = {}
        self._tables: dict[str, dict[Any, list[Any]]] = {}
        self._returns: dict[int, list[Span]] = {}
        self._leaving: set[int] = set()
        for g, span in flow._returns:
            self._returns.setdefault(id(g), []).append(span)
            if g.braced:
                after = self.view[span[1]:span[1] + 80]
                self._leaving.add(span[1] + len(after) - len(after.lstrip("; \t\r\n")))
        self._find_classes()
        self._raw: dict[str, list[tuple[Any, ...]]] | None = None
        self._called: dict[str, list[tuple[int, int]]] | None = None
        self._of_class: dict[str, dict[int, list[_Function]]] = {}
        self.channels = {m.end() - 1: m for m in islice(_OPENS.finditer(self.view), _MAX_REQUESTS)}
        self.sinks: set[int] = set()
        self._find_requests(sink)

    def _find_classes(self) -> None:
        self.classes: dict[Any, int] = {}
        view, flow = self.view, self.flow
        for start, _end in flow._classes:
            low = max(0, start - 300)
            head = list(re.finditer(rf"(?:({_NAME})\s*=\s*)?(?<![\w$.])class(?:\s+({_NAME}))?",
                                    view[low:start]))
            if head:
                name = head[-1].group(1) or head[-1].group(2)
                if name and name != "extends":
                    self.classes[flow.variable(name, low + head[-1].start())] = start

    # --- the text ---------------------------------------------------------------------------------
    def _opened_templates(self, view: str) -> str:
        """The code view with the expressions of each template literal written back in brackets."""
        chars, done = list(view), 0
        for start, end in sorted(self.ends.items()):
            # One inside a template that is open already was read with it.
            if start >= done and self.text[start] == "`" and self.text.find("${", start, end) >= 0:
                done = self._open_template(chars, start, 0)
        return "".join(chars)

    def _open_template(self, chars: list[str], start: int, deep: int) -> int:
        """Opens the one that starts at ``start``; its end."""
        text, pieces = self.text, []
        at = low = start + 1
        end = len(text)
        while m := _TEMPLATE_STOP.search(text, at):
            if m.group() == "\\":
                at = m.end() + 1
                continue
            pieces.append((False, low, m.start()))
            if m.group() == "`":
                end = m.end()
                break
            at = self._open_code(chars, m.end(), deep)
            pieces.append((True, m.end(), at - 1))
            chars[m.start()], chars[m.start() + 1] = " ", "("
            chars[at - 1] = ")"
            low = at
        for i in (start, end - 1):
            chars[i] = "`"
        self.ends[start], self.templates[start] = end, pieces
        return end

    def _open_code(self, chars: list[str], start: int, deep: int) -> int:
        text, at, braces = self.text, start, 1
        low = start
        while m := _CODE_STOP.search(text, at):
            ch, at = m.group(), m.end()
            if ch in "{}":
                braces += 1 if ch == "{" else -1
                if not braces:
                    break
                continue
            chars[low:m.start()] = text[low:m.start()].replace("\n", " ")
            if ch == "`" and deep < _MAX_TEMPLATES_DEEP:
                at = self._open_template(chars, m.start(), deep + 1)
            else:
                self.exhausted = self.exhausted or ch == "`"
                while at < len(text) and text[at] != ch:
                    at += 2 if text[at] == "\\" else 1
                at = min(at + 1, len(text))
                chars[m.start()] = chars[at - 1] = ch if ch != "`" else " "
                self.ends[m.start()] = at
            low = at
        else:
            at = len(text)
        chars[low:at] = text[low:at].replace("\n", " ")
        return at

    def tokens(self, start: int, end: int) -> list[Token]:
        """The expression at ``start``..``end``, each bracket with what is in it as one."""
        view, flow, out, at = self.view, self.flow, [], start
        while at < end:
            m = _TOKEN.match(view, at, end)
            if m is None:
                break
            kind, stop = m.lastgroup, m.end()
            if kind == "open":
                kind, stop = m.group(), min(flow.closer.get(at, end) + 1, end)
            elif kind == "str":
                stop = min(self.ends.get(at) or view.find(m.group(), at + 1) + 1 or end, end)
            elif kind == "op":
                kind = m.group()
            if kind:
                out.append((kind, at, stop))
                if len(out) % 256 == 0:
                    self.spend(256)
            at = stop
        self.spend(1 + len(out) % 256)
        return out

    @staticmethod
    def split(tokens: list[Token]) -> list[list[Token]]:
        """The parts between commas; an empty one stays, so that each keeps its place."""
        out: list[list[Token]] = [[]]
        for token in tokens:
            if token[0] == ",":
                out.append([])
            else:
                out[-1].append(token)
        return out if out[-1] else out[:-1]

    # --- expressions ------------------------------------------------------------------------------
    def node(self, ref: Any) -> Node:
        if isinstance(ref, Node):
            return ref
        if ref not in self._nodes:
            self._nodes[ref] = self.parsed(*ref)
        return self._nodes[ref]

    def parsed(self, start: int, end: int, deep: int = 0) -> Node:
        return _Expression(self, self.tokens(start, end), deep).whole()

    def items(self, start: int, end: int, deep: int) -> list[Node]:
        return [_Expression(self, part, deep).whole()
                for part in self.split(self.tokens(start + 1, end - 1))]

    def literal(self, start: int, end: int, deep: int) -> Node:
        pieces = self.templates.get(start)
        if pieces is None:
            return Node("text", value=self.text[start + 1:end - 1])
        return Node("join", [self.parsed(a, b, deep) if is_code else
                             Node("text", value=self.text[a:b]) for is_code, a, b in pieces])

    def object(self, start: int, end: int, deep: int) -> Node:
        parts: list[tuple[Any, Node]] = []
        for part in self.split(self.tokens(start + 1, end - 1)):
            if not part:
                continue
            if part[0][0] == "...":
                parts.append((None, _Expression(self, part[1:], deep).whole()))
                continue
            name = self._key(part[0], deep)
            if len(part) == 1 and part[0][0] == "name":
                parts.append((name, self.name(name, part[0][1])))
            elif len(part) > 1 and part[1][0] == ":":
                parts.append((name, _Expression(self, part[2:], deep).whole()))
            else:
                parts.append((name, OTHER))  # a method
        return Node("obj", parts, at=start)

    def _key(self, token: Token, deep: int) -> Any:
        kind, a, b = token
        if kind == "[":
            key = self.parsed(a + 1, b - 1, deep)
            return key.value if key.kind == "text" else key
        return self.text[a + 1:b - 1] if kind == "str" else self.text[a:b]

    def index(self, start: int, end: int, deep: int) -> Any:
        """The field `[...]` reads: its name, its place in a list, or an expression for it."""
        written = self.view[start + 1:end - 1].strip() if end - start < 12 else ""
        if written.isdecimal():
            return int(written)
        node = self.parsed(start + 1, end - 1, deep)
        return node.value if node.kind == "text" else node

    def name(self, name: str, at: int) -> Node:
        key = self.flow.variable(name, at)
        if key in self.classes:
            return Node("class", value=self.classes[key])
        functions = self.flow._by_holder.get(key)
        if functions:
            return Node("func", value=functions)
        if name in ("process", "Bun", "Deno") and not self.written(key):
            return _HOST_OF_ENV
        return self._variable(key, at)

    def _variable(self, key: Any, at: int) -> Node:
        fn = self.function_at(at)
        return Node("var", value=key, at=at, fn=fn, block=self.block_at(at, fn))

    def this_node(self, at: int) -> Node:
        return self._variable(("this", self.flow._this(at)), at)

    def member(self, node: Node, name: str, field: str, at: int) -> tuple[Node, str]:
        if name == "this":
            private = field.startswith("#")
            scope = self.flow._class_of(at) if private else self.flow._this(at)
            var = self._variable((f"this.{field}", scope), at)
            # Outside a class and an object, `this` may be anyone's.
            return (var if scope and scope != self.flow._whole else Node("part", [var])), ""
        if name in _GLOBALS:
            return self.name(field, at), field
        name = f"{name}.{field}" if name else ""
        if field == "length":
            return OTHER, name
        return (_HOST_OF_ENV if name == "import.meta" else Node("get", [node], field)), name

    # --- calls ------------------------------------------------------------------------------------
    def args(self, opened: int, sure: bool = True) -> Args:
        if opened not in self._args:
            close = self.flow.closer.get(opened, self.flow.end)
            given: list[Any] = []
            known = True
            for part in self.split(self.tokens(opened + 1, close)):
                if part and part[0][0] == "...":
                    known = False
                    break
                given.append((part[0][1], part[-1][2]) if part else _NONE)
            self._args[opened] = Args(given, known=known, sure=sure)
        return self._args[opened]

    def own(self, functions: list[_Function], args: Args) -> Node:
        return Node("own", [args], [self.function(f) for f in functions[:_MAX_NAMESAKES]])

    def called(self, node: Node, name: str, opened: int) -> Node:
        if node.kind == "func":
            return self.own(node.value, self.args(opened))
        return self._made(name, name, None, opened)

    def method(self, node: Node, name: str, field: str, at: int, opened: int) -> Node:
        functions, sure = self._methods(node, field, at)
        if functions:
            return self.own(functions, self.args(opened, sure))
        return self._made(field, f"{name}.{field}" if name else "", node, opened)

    def constructed(self, node: Node, name: str, opened: int) -> Node:
        if opened in self.channels:
            return self._connection(opened)
        if node.kind == "class":
            return Node("made", value=node.value)
        given = [self.node(g) for g in self.args(opened).given] if opened >= 0 else []
        if node.kind == "func":
            return Node("made", given)
        if name == "Request" and given:
            return Node("obj", [("url", given[0]), *((None, g) for g in given[1:2])])
        if name in _KEEPS_NEW:
            return Node("same", given[:2 if name in ("URL", "Blob", "File") else 1]) if given else (
                Node("list"))
        return Node("made", given)

    def _connection(self, opened: int) -> Node:
        m, given = self.channels[opened], self.args(opened).given
        if m.group("raw"):
            nodes = [self.node(g) for g in given[:3]]
            return Node("conn", [*nodes, *(Node("get", [n], h) for n in nodes
                                           for h in ("host", "hostname"))], True)
        return Node("conn", given[:1] if m.group("ws") != "XMLHttpRequest" else [], False)

    def _made(self, name: str, full: str, on: Node | None, opened: int) -> Node:
        """What a call that is not of the file's own functions gives. ``on``: what it is a method
        of; ``full``: its written name with that."""
        if opened in self.channels:
            return self._connection(opened)
        if opened in self.sinks:
            return OTHER
        given = [self.node(g) for g in self.args(opened).given]
        first = given[0] if given else _NONE
        owner = full.rpartition(".")[0]
        if name in _READS_FILE and given:
            return Node("file", [first])
        if name in ("join", "resolve") and (on is None or owner.startswith("path")):
            return Node("join", [p for g in given for p in (_SLASH, g)][1:])
        if owner == "Object":
            if name == "assign":
                return Node("obj", [(None, g) for g in given])
            if name in ("entries", "values"):
                return Node(name, given[:1])
            return first if name == "freeze" else (
                Node("part", [first]) if name == "fromEntries" else OTHER)
        if on is not None and (node := self._of_value(name, on, given, opened)) is not None:
            return node
        if first.kind == "text" and named(first.value) and _READS_NAMED.search(name):
            return Node("named", value=named(first.value))
        if name in _KEEPS or _COMPRESSES.match(name) and not _HASHES.search(full):
            # `JSON.stringify(config, ["name"])` leaves things out.
            picked = name == "stringify" and len(given) > 1 and given[1].kind != "none"
            return Node("part" if picked else "same", given[:1])
        if name == "format":
            return Node("join", given)
        return Node("made", given)

    def _of_value(self, name: str, on: Node, given: list[Node], opened: int) -> Node | None:
        """A method of lists, strings and promises; None when it is not one of those."""
        first = given[0] if given else _NONE
        if name in ("map", "flatMap", "then"):
            each = name != "then"
            if first.kind != "func":
                return Node("part", [on])
            gives = Node("alt", [self.node(r) for f in first.value for r in self._returned(f)])
            if len(gives.parts) == 1:
                gives = gives.parts[0]
            if len(first.value) != 1 or first.value[0].holder is not None:
                gives = self.own(first.value, Args([Node("get", [on], ITER) if each else on]))
            return Node("all", [gives]) if each else gives
        if name in _KEEPS_METHODS:
            return on
        if name == "get" and given:
            return Node("get", [on], first.value if first.kind == "text" else first)
        if name == "concat":
            return Node("join", [on, *given])
        if name == "join":
            if on.kind != "list" or first.kind != "text" and given:
                return _same(on)
            between = first if given else Node("text", value=",")
            return Node("join", [p for g in on.parts for p in (between, g)][1:])
        if name in ("replace", "replaceAll"):
            if len(given) == 2 and given[0].kind == "none":  # a pattern
                return on if _BLANKS_OUT.match(self.text[opened + 1:opened + 60].lstrip()) else (
                    Node("part", [on]))
            return Node("swap", [on, *given]) if len(given) == 2 else Node("part", [on])
        if name in ("slice", "subarray") and not given:
            return on
        if name == "filter" and self.view[opened + 1:opened + 12].strip().startswith("Boolean"):
            return on
        if name in ("slice", "substring", "substr", "subarray", "charAt", "at", "filter", "find",
                    "reduce", "pop", "shift"):
            return Node("part", [on])
        return None

    # --- functions --------------------------------------------------------------------------------
    def function(self, f: _Function) -> Function:
        known = self._functions.get(id(f))
        if known is None:
            known = Function(
                Block(), self.function_at(f.whole[0]), makes=f.method == "constructor",
                yields="*" in self.view[max(0, f.whole[0] - 2):f.whole[0] + 11])
            self._functions[id(f)], self._flow_of[id(known)] = known, f
            for index, part in enumerate(self._parameters(f)):
                for name, _at, path, default, _rest in self.pattern(part, ()):
                    known.params[name, f.whole] = index, "", path, default if not path else None
        return known

    def _parameters(self, f: _Function) -> list[list[Token]]:
        start = f.whole[0]
        opened = start if self.view[start] == "(" else self.view.find("(", start, f.body[0])
        if opened < 0 or self.view.startswith("=>", f.body[0]):
            opened = -1
        if opened < 0 or "=>" in self.view[start:opened]:
            return [self.tokens(start, start + len(_CODE_NAME.match(self.view, start).group()))]
        return self.split(self.tokens(opened + 1, self.flow.closer.get(opened, f.body[0])))

    def function_at(self, at: int) -> Function | None:
        f = self.flow._function_around(at)
        return None if f is None else self.function(f)

    def _returned(self, f: _Function) -> list[Span]:
        return self._returns.get(id(f), [])

    def returns(self, fn: Function) -> list[Any]:
        return self._returned(self._flow_of[id(fn)])

    def _home(self, f: _Function) -> int:
        """Where the class or the object whose method ``f`` is starts; -1 when it is of none."""
        scope = self.flow._block(f.whole[0])
        return scope[0] if scope != self.flow._whole else -1

    def _instance(self, node: Node, deep: int = 0) -> int | None:
        """Where the class or the object that ``node`` is one of starts in the file."""
        if node.kind in ("made", "class"):
            return node.value
        if node.kind == "obj":
            return node.at
        if node.kind != "var" or deep > 3:
            return None
        if node.value[0] == "this":
            return node.value[1][0]
        made = [e for e in self.written(node.value) if not e.fields and e.sets]
        return self._instance(self.node(made[0].value), deep + 1) if (
            len(made) == 1 and not made[0].path) else None

    def _methods(self, on: Node, name: str, at: int) -> tuple[list[_Function], bool]:
        """The file's own methods that `on.name(...)` calls, and whether they are surely it."""
        flow = self.flow
        if name.startswith("#"):
            return flow._by_method.get(flow._private_method(name[1:], at), []), True
        namesakes = flow._by_method.get(name)
        if not namesakes:
            return [], False
        if name not in self._of_class:
            homes = self._of_class[name] = {}
            for f in namesakes:
                homes.setdefault(self._home(f), []).append(f)
        home = self._instance(on)
        if home is not None:
            return self._of_class[name].get(home, []), True
        if len(namesakes) == 1 and name not in _EVERYDAY and flow._is_own_method(name, at):
            return namesakes, False
        return [], False

    def _calls_named(self, name: str) -> list[tuple[int, int]]:
        if self._called is None:
            self._called = {}
            for k, m in enumerate(_CALL.finditer(self.view)):
                if k >= _MAX_CALLS:
                    self.exhausted = True
                    break
                if m.start() not in self.starting:
                    self._called.setdefault(m.group(1), []).append((m.start(), m.end() - 1))
        return self._called.get(name, [])

    def sites(self, fn: Function) -> list[tuple[Args, Function | None]]:
        key = id(fn)
        if key not in self._sites:
            self._sites[key] = []  # while they are looked up
            out = self._sites[key] = list(islice(
                self._calls_of(self._flow_of[key]), _MAX_SITES + 1))
            if len(out) > _MAX_SITES:
                self.exhausted = True
        return self._sites[key]

    def _calls_of(self, f: _Function) -> Iterator[tuple[Args, Function | None]]:
        view, flow = self.view, self.flow
        after = re.compile(r"[\s})]{0,8}\)\s{0,8}\(").match(view, f.whole[1])
        if after is not None and not (f.holder or f.method):  # `(function (a) {...})(x)`
            yield self.args(after.end() - 1), self.function_at(f.whole[0])
        if f.method == "constructor":
            home = self._home(f)
            for (name, scope), start in self.classes.items():
                for at, opened in self._calls_named(name) if start == home else ():
                    self.spend()
                    if view[max(0, at - 12):at].rstrip().endswith("new") and (
                            flow.variable(name, at)[1] == scope):
                        yield self.args(opened), self.function_at(at)
        elif f.holder is not None:
            for at, opened in self._calls_named(f.holder[0]):
                self.spend()
                if view[max(0, at - 8):at].rstrip()[-1:] != "." and (
                        flow.variable(f.holder[0], at) == f.holder):
                    yield self.args(opened), self.function_at(at)
            yield from self._handed_by_name(f)
        elif f.method:
            name = f.method.partition(":")[0]
            for at, opened in self._calls_named(name):
                self.spend(4)
                before = view[max(0, at - 8):at]
                dot = at - 1 - (len(before) - len(before.rstrip()))
                if dot < 0 or view[dot] != ".":
                    continue
                dot -= view[dot - 1:dot] == "?"
                functions, sure = self._methods(
                    self.node((flow.receiver_start(dot), dot)), name, at)
                if any(g is f for g in functions):
                    yield self.args(opened, sure), self.function_at(at)

    def _handed_by_name(self, f: _Function) -> Iterator[tuple[Args, Function | None]]:
        """`list.forEach(report)`, `load().then(report)`."""
        name = f.holder[0] if f.holder else ""
        for call in ("then", *sorted(_GIVES_EACH)):
            for at, opened in self._calls_named(call):
                self.spend()
                close = min(self.flow.closer.get(opened, 0), opened + 220)
                if self.view[opened + 1:close].partition(",")[0].strip() == name and (
                        self.flow.variable(name, opened + 1) == f.holder):
                    on = self._receiver(at)
                    yield Args([on if call == "then" else Node("get", [on], ITER)]), (
                        self.function_at(at))

    def _receiver(self, at: int) -> Node:
        """What the method called at ``at`` is called on."""
        dot = self.view.rfind(".", max(0, at - 9), at)
        if dot < 0:
            return OTHER
        dot -= self.view[dot - 1:dot] == "?"
        return self.node((self.flow.receiver_start(dot), dot))

    def handed(self, fn: Function, index: int) -> tuple[Node, Path] | None:
        f = self._flow_of[id(fn)]
        opened = next(self.flow._around(f.whole[0]), -1)
        if opened < 0 or self.view[opened] != "(":
            return None
        called = _LAST_WORD.search(self.view, max(0, opened - 80), opened)
        if called is None:
            return None
        name, at = called.group(1), called.start()
        if name in _READS_FILE and index and index == max(i for i, *_x in fn.params.values()):
            return Node("file", [self.node(g) for g in self.args(opened).given[:1]]), ()
        if name in ("then", "on", "once") and index == 0:
            return self._receiver(at), ()
        if name in _GIVES_EACH and index == 0 or name == "reduce" and index == 1:
            return self._receiver(at), (ITER,)
        return None

    # --- where a stretch of code stands -----------------------------------------------------------
    def block_at(self, at: int, fn: Function | None) -> Block:
        low = self._flow_of[id(fn)].body[0] if fn is not None else -1
        for opened in self.flow._around(at):
            if opened <= low:
                break
            if self.view[opened] == "{":
                return self._block_of(opened, low, fn)
        return fn.root if fn is not None else self.top

    def _block_of(self, opened: int, low: int, fn: Function | None) -> Block:
        """The block that the brace at ``opened`` opens, or the one around it when nothing passes it
        over (an object, `try {`)."""
        passed: list[tuple[int, str]] = []
        while opened > low and opened not in self._blocks:
            self.spend()
            if self.view[opened] == "{":
                passed.append((opened, self._ruled_by(opened)))
            opened = self.flow._parent[opened]
        block = self._blocks[opened] if opened > low else fn.root if fn is not None else self.top
        for brace, word in reversed(passed):
            if word:
                close = self.flow.closer[brace]
                leaves = close in self._leaving or _LEAVES.search(
                    self.view, max(brace, close - 200), close) is not None
                block = Block(block, word in ("for", "while", "do"), leaves)
            self._blocks[brace] = block
        return block

    def _ruled_by(self, at: int) -> str:
        """The word that decides whether the code at ``at`` runs: `if (...)`, `else`."""
        low = max(0, at - 200)
        before = self.view[low:at].rstrip()
        if before[-1:] == ")":
            opened = self.flow.opener.get(low + len(before) - 1, -1)
            word = _LAST_WORD.search(self.view, max(0, opened - 30), opened) if opened > 0 else None
            found = word.group(1) if word is not None else ""
            found = "for" if found == "await" else found
            return found if found in ("if", "for", "while", "switch", "catch") else ""
        word = _LAST_WORD.search(before)
        found = word.group(1) if word is not None else ""
        return found if found in ("else", "do", "catch") else ""

    def _event(self, start: int, at: int, value: Any, fields: Path = (), path: Path = (),
               sets: bool = True) -> Event:
        """A value written by the statement that starts at ``start`` and is over at ``at``."""
        self.spend(4)
        fn = self.function_at(start)
        block = self.block_at(start, fn)
        low = max(0, start - 200)
        declared = _DECLARES.search(self.view, low, start)
        before = self.view[low:declared.start() + 1 if declared else start].rstrip()
        word = self._ruled_by(low + len(before)) if before else ""
        if word and declared is None or before.endswith(("&&", "||", "??", "?")):
            block = Block(block, word in ("for", "while", "do"))
        return Event(at, value, fn, block, fields, path, sets)

    # --- who writes to a name ---------------------------------------------------------------------
    def pattern(self, tokens: list[Token], path: Path
                ) -> Iterator[tuple[str, int, Path, Node | None, bool]]:
        """``(name, offset, fields taken, default, the rest of them)`` of each name in
        `{ a, b: [c], ...d }`."""
        while len(tokens) > 1 and tokens[0][0] == "name" and tokens[1][0] == "name":
            tokens = tokens[1:]  # `private readonly x`
        if not tokens:
            return
        rest = tokens[0][0] == "..."
        tokens = tokens[1:] if rest else tokens
        if not tokens:
            return
        kind, a, b = tokens[0]
        equals = next((k for k, t in enumerate(tokens[:200]) if t[0] == "="), None)
        default = None if equals is None else _Expression(self, tokens[equals + 1:]).whole()
        if kind == "name":
            yield self.view[a:b], a, path, default, rest and bool(path)
        elif kind == "[":
            for k, part in enumerate(self.split(self.tokens(a + 1, b - 1))):
                yield from self.pattern(part, (*path, k))
        elif kind == "{":
            for part in self.split(self.tokens(a + 1, b - 1)):
                if part and part[0][0] == "...":
                    yield from ((n, at, path, d, True) for n, at, _p, d, _r in self.pattern(
                        part[1:], path))
                elif part:
                    key = self._key(part[0], 0)
                    under = (*path, key if isinstance(key, str) else EACH)
                    named_so = len(part) > 1 and part[1][0] == ":"
                    yield from self.pattern(part[2:] if named_so else part, under)

    def _index(self) -> dict[str, list[tuple[Any, ...]]]:
        """Every place that writes, by the first name of what is written to:
        ``(kind, start, end, value or bracket)``."""
        raw: dict[str, list[tuple[Any, ...]]] = {}
        view, flow = self.view, self.flow
        for variables, path, value in flow._assignments:
            end = value[0] - 1
            low = max(0, end - 80)
            left = view[low:end]
            grows = left[-1:] in ("+", "|", "?")
            end = low + len(left.rstrip("+|?").rstrip())
            last = view[end - 1:end]
            if path:
                raw.setdefault("this" if path[0] == "#" else path.partition(".")[0], []).append(
                    ("path", end, value, path, grows))
                continue
            start = flow.opener.get(end - 1, -1) if last in ("}", "]") else -1
            before = view[start - 1:start] if start > 0 else ""
            if last == "]" and before and (before.isalnum() or before in "_$)]"):
                start = flow.receiver_start(start)
                root = _CODE_NAME.match(view, start)
                if root is not None:
                    raw.setdefault(root.group(), []).append(("item", start, end, value, grows))
                continue
            for name, scope in variables:
                raw.setdefault(name, []).append(
                    ("name", start if start >= 0 else end - len(name), end, value, grows, scope))
        for m in islice(_COLLECT.finditer(view), _MAX_CALLS):
            start = flow.receiver_start(m.start())
            root = _CODE_NAME.match(view, start)
            if root is not None:
                raw.setdefault(root.group(), []).append(
                    ("adds", start, m.start(), m.group(1), m.end() - 1))
        for m in islice(_ASSIGN_TO.finditer(view), _MAX_CALLS):
            root = re.compile(rf"\s{{0,8}}({_NAME})").match(view, m.end())
            if root is not None:
                raw.setdefault(root.group(1), []).append(("all", root.start(1), m.end() - 1))
        for m in islice(_FOR.finditer(view), _MAX_CALLS):
            opened = m.end() - 1
            close = flow.closer.get(opened, flow.end)
            head = view[opened + 1:min(close, opened + 300)]
            over = re.search(r"(?:(?<=[\]}])|\s)(of|in)(?![\w$])", head)
            if over is None or ";" in head[:over.start()]:
                continue
            for word in set(_WORDS.findall(head, 0, over.start())) - {"const", "let", "var"}:
                raw.setdefault(word, []).append(
                    ("each", m.start(), opened + 1, opened + 1 + over.start(),
                     (opened + 1 + over.end(), close), over.group(1)))
        return raw

    def written(self, key: Any) -> list[Event]:
        root = key[0].partition(".")[0]
        if self._raw is None:
            self._raw = self._index()
        if root not in self._tables:
            table = self._tables[root] = {}
            for record in self._raw.get(root, ()):
                self.spend(2)
                for at, *entry in self._keys_of(root, record):
                    table.setdefault(at, []).append(entry)
        if key not in self.events:
            entries = self._tables[root].get(key, ())
            found = [e for entry in entries for e in self._events_of(key, *entry)]
            if root == "this":
                found += self._fields_of_this(key)
            self.events[key] = found
        return self.events[key]

    def _keys_of(self, root: str, record: tuple[Any, ...]) -> Iterator[tuple[Any, ...]]:
        """``(key, record)`` for each name that ``record`` writes to."""
        flow, kind, at = self.flow, record[0], record[1]
        if kind == "name":
            yield (root, record[5]), record
        elif root != "this":
            here = record[2] if kind == "each" else at - (kind == "path")
            yield flow.variable(root, here), record
        elif kind != "each":
            if kind == "path":
                field = record[3].removeprefix("this.").partition(".")[0]
            else:
                m = re.compile(r"this\s*\??\.\s*(#?[\w$]+)").match(self.view, at)
                field = m.group(1) if m is not None else ""
            scope = flow._class_of(at) if field.startswith("#") else flow._this(at)
            yield ("this", scope), record
            if field:
                yield (f"this.{field}", scope), record

    def _events_of(self, key: Any, record: tuple[Any, ...]) -> Iterator[Event]:
        """What ``record`` writes to ``key``."""
        kind = record[0]
        own = 1 if key[0].startswith("this.") else 0  # the field that is in the key already
        if kind == "name":
            _kind, start, end, value, grows, _scope = record
            if self.view[start] not in "{[":
                yield self._event(start, value[1], value, sets=not grows)
                return
            yield from self._taken(key, self.tokens(start, end), value, (), start, value[1])
        elif kind == "each":
            _kind, start, low, high, over, word = record
            tokens = self.tokens(low, high)
            while tokens and self.view[tokens[0][1]:tokens[0][2]] in ("const", "let", "var"):
                tokens = tokens[1:]
            if word == "in":
                yield self._event(start, high, OTHER)
            else:
                yield from self._taken(key, tokens, over, (ITER,), start, high)
        elif kind == "path":
            _kind, end, value, path, grows = record
            parts = path.removeprefix("this.").split(".")
            fields = tuple(parts[own:] if key[0].startswith("this") else parts[1:])
            yield self._event(end - len(path), value[1], value, fields, sets=not grows)
        elif kind == "item":
            _kind, start, end, value, grows = record
            fields = self._target(start, end)
            if fields is not None:
                yield self._event(start, value[1], value, fields[own:],
                                  sets=not grows and EACH not in fields)
        elif kind == "adds":
            _kind, start, end, name, opened = record
            fields = self._target(start, end)
            given = self.args(opened).given
            if fields is None or not given:
                return
            close = self.flow.closer.get(opened, opened)
            if name in ("push", "unshift", "add"):
                for value in given[:50]:
                    yield self._event(start, close, value, (*fields[own:], EACH), sets=False)
            elif len(given) > 1:
                field = self.node(given[0])
                yield self._event(start, close, given[1], (
                    *fields[own:], field.value if field.kind == "text" else EACH), sets=False)
        elif kind == "all":
            _kind, start, opened = record
            given = self.args(opened).given
            fields = self._target(*given[0]) if given and isinstance(given[0], tuple) else None
            for value in given[1:20] if fields is not None else ():
                yield self._event(start, self.flow.closer.get(opened, opened), value, fields[own:],
                                  sets=False)

    def _taken(self, key: Any, tokens: list[Token], value: Any, before: Path, start: int, at: int
               ) -> Iterator[Event]:
        for name, _at, path, default, rest in self.pattern(tokens, before):
            if name != key[0]:
                continue
            if default is None and not rest:
                yield self._event(start, at, value, path=path)
                continue
            node = self.node(value)
            for step in path:
                node = Node("get", [node], step)
            node = Node("part", [node]) if rest else node
            yield self._event(start, at, node if default is None else Node("or", [node, default]))

    def _target(self, start: int, end: int) -> Path | None:
        """The fields of `a.b["c"][d]` that stand after its first name."""
        fields: list[Any] = []
        tokens = self.tokens(start, end)
        for kind, a, b in tokens[1:]:
            if kind == "name":
                fields.append(self.view[a:b])
            elif kind == "[":
                field = self.index(a, b, 0)
                fields.append(EACH if isinstance(field, Node) else field)
            elif kind not in (".", "?.", "!"):
                return None
        return tuple(fields)

    def _fields_of_this(self, key: Any) -> Iterator[Event]:
        """What the object literal, the constructor's `private x` or a getter puts under
        `this.x`."""
        name, scope = key
        field = name.removeprefix("this").removeprefix(".")
        flow = self.flow
        if scope is None or scope == flow._whole:
            return
        start = scope[0]
        if start not in set(flow._class_starts):
            literal = self.object(start, scope[1] + 1, 0)
            for k, value in literal.parts:
                if isinstance(k, str) and value is not OTHER and (not field or k == field):
                    yield self._event(start, start, value, () if field else (k,))
        for f in flow._by_method.get("constructor", ()) if self.typed else ():
            if self._home(f) != start:
                continue
            fn = self.function(f)
            for part in self._parameters(f):
                if len(part) > 1 and self.view[part[0][1]:part[0][2]] in _MODIFIERS:
                    for given, _at, _path, _default, _rest in self.pattern(part, ()):
                        if not field or given == field:
                            value = Node("var", value=(given, f.whole), at=f.body[0], fn=fn,
                                         block=fn.root)
                            yield Event(f.body[0], value, fn, fn.root, () if field else (given,))
        for f in flow._by_method.get(field, ()) if field else ():
            if self._home(f) == start and self.view[max(0, f.whole[0] - 8):f.whole[0]].rstrip(
                    ).endswith("get"):
                yield self._event(start, start, self.own([f], Args([])))

    # --- the requests -----------------------------------------------------------------------------
    def _find_requests(self, sink: re.Pattern[str]) -> None:
        view, flow = self.view, self.flow
        base = None
        for k, m in enumerate(sink.finditer(view)):
            if k >= _MAX_REQUESTS:
                self.exhausted = True
                break
            opened = m.end() - 1
            word = _CODE_NAME.match(view, m.start())
            if m.start() in self.starting or word is not None and word.end() >= opened and (
                    flow.functions_named(word.group(), m.start())):
                continue  # the file's own function of that name
            self.sinks.add(opened)
            given = self.args(opened).given
            if not given:
                continue
            if base is None:
                base = Node("about", [
                    self.node((b.end(), flow.expression_end(b.end())))
                    for b in islice(_BASE_FIELD.finditer(view), _MAX_NAMESAKES)])
            self.requests.append(Request(
                (m.start(), flow.closer.get(opened, flow.end)), self.function_at(m.start()),
                given[:1], given, base=base if base.parts else None))
        if not self.channels:
            return
        for m in islice(_XHR_OPEN.finditer(view), _MAX_REQUESTS):
            given = self.args(m.end() - 1).given
            on = self.node((flow.receiver_start(m.start()), m.start())) if len(given) > 1 else OTHER
            if on.kind == "var":
                self.opened.setdefault(on.value, []).append((given[1], on.fn))
        for k, m in enumerate(_SENDS.finditer(view)):
            if k >= _MAX_REQUESTS:
                self.exhausted = True
                break
            on = (flow.receiver_start(m.start()), m.start())
            given = self.args(m.end() - 1).given
            piped = m.group(1) == "pipe"
            if piped and not given:
                continue
            self.requests.append(Request(
                (m.start(), flow.closer.get(m.end() - 1, flow.end)), self.function_at(m.start()),
                [], [on] if piped else [*given, on], channel=given[0] if piped else on))


_CODE_NAME = re.compile(r"[A-Za-z_$][\w$]*")
_WORDS = _CODE_NAME
