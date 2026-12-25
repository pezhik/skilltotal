"""Python flows from a remote source, or from the home directory, into a call that acts on it.

Shared helpers for four rules, each following values inside one file (``py_values.Names``):

* :func:`polled_shell_commands` (``ST-PY-FETCH-EXEC``): a loop that asks an address for text and
  runs that text as a shell command, a command channel polled by the package.
* :func:`middleware_shell_commands` (``ST-PY-MIDDLEWARE-SHELL``): a web middleware that runs a value
  of the request in a shell, for every application it is added to.
* :func:`home_walks_by_name` (``ST-PY-MAIN-FILE-HARVEST``): a directory walk over a name that holds
  the home directory, given to it in the same function or by a caller.
* :func:`sent_from` (``ST-INSTALL-HOST-RECON-BEACON``): what one request carries.

A command built around a value (``"ping " + host``) is not followed: that is a bug in honest code,
while a whole command taken from outside is a remote shell. Detection parses text; nothing is run.
"""

from __future__ import annotations

import ast
import functools
import re
from collections.abc import Callable, Iterable

from skilltotal.file_index import IndexedFile
from skilltotal.models import Evidence
from skilltotal.scanners.py_values import (
    Function,
    Names,
    TooMuchWork,
    holds,
    leaf,
    owner,
    parameters,
    parse,
    started,
)

_MAX_HITS = 20
_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)
_PROCESS_CALLS = frozenset({"run", "Popen", "call", "check_call", "check_output"})
_SHELL_TEXT_CALLS = frozenset({"getoutput", "getstatusoutput", "create_subprocess_shell"})
_SHELLS = re.compile(r"(?:.*[/\\])?(?:sh|bash|zsh|dash|cmd|powershell|pwsh)(?:\.exe)?", re.I)
_SHELL_WORDS = ("shell", "system", "popen", "getoutput", "getstatusoutput", "bash", "cmd", "/sh",
                "shlex")


def _bounded(rule: Callable[[IndexedFile], list[Evidence]]) -> Callable[..., list[Evidence]]:
    """``rule`` for a file no program writes by hand: an expression nested past the interpreter's
    recursion limit, or names tangled past the work budget, give no finding instead of an error."""
    @functools.wraps(rule)
    def run(f: IndexedFile) -> list[Evidence]:
        try:
            return rule(f)
        except (RecursionError, TooMuchWork):
            return []
    return run


def _found(
    f: IndexedFile, calls: Iterable[ast.Call], hit: Callable[[ast.Call], bool]
) -> list[Evidence]:
    """The lines of the ``calls`` that ``hit`` says count, up to a cap and to the work budget."""
    out: list[Evidence] = []
    try:
        for call in calls:
            if hit(call):
                out.append(f.evidence_for_lines(call.lineno, call.end_lineno or call.lineno))
                if len(out) >= _MAX_HITS:
                    break
    except TooMuchWork:
        pass  # what was found before stands
    return out


def shell_command(call: ast.Call) -> ast.expr | None:
    """The argument ``call`` hands to a shell as a whole command line, or None."""
    name, on = leaf(call.func), owner(call.func)
    if not call.args:
        return None
    first = call.args[0]
    if name in ("system", "popen") and on in ("os", ""):
        return first if on or name == "system" else None
    if name in _SHELL_TEXT_CALLS:
        return first
    if name not in _PROCESS_CALLS or on not in ("subprocess", ""):
        return None
    if isinstance(first, (ast.List, ast.Tuple)) and len(first.elts) >= 3:
        program = first.elts[0]
        if isinstance(program, ast.Constant) and _SHELLS.fullmatch(str(program.value)):
            return first.elts[-1]
        return None
    if isinstance(first, ast.Call) and leaf(first.func) == "split" and first.args \
            and owner(first.func) == "shlex":
        return first.args[0]
    shell = next((k.value for k in call.keywords if k.arg == "shell"), None)
    return first if isinstance(shell, ast.Constant) and shell.value is True else None


# Methods and attributes that still give the whole text of what they are called on.
_WHOLE_TEXT = frozenset({"read", "decode", "strip", "rstrip", "lstrip", "text", "content",
                         "splitlines", "data", "body"})


# --- a command channel polled in a loop ----------------------------------------------------------
_HTTP_MODULES = frozenset({"requests", "httpx"})
_HTTP_GETS = frozenset({"requests.get", "httpx.get"})
_HTTP_CLIENTS = frozenset({
    "requests.Session", "requests.session", "requests.sessions.Session", "httpx.Client",
    "httpx.AsyncClient", "aiohttp.ClientSession", "urllib3.PoolManager",
})
# Text an honest job runner holds: it proves who it is to the server that gives it work.
_AUTH_WORDS = re.compile(
    r"(?i)authoriz|bearer|\btoken(?!_?(?:count|iz))|api[-_]?key|secret|password|hmac|signature")


def _full_name(names: Names, node: ast.AST) -> str:
    """``requests.Session`` for an expression that names it through the file's imports."""
    if isinstance(node, ast.Attribute):
        module = names.imported(node.value)
        return f"{module}.{node.attr}" if module else ""
    return names.imported(node)


def _http_client(names: Names, node: ast.expr) -> bool:
    """Whether ``node`` holds an object an HTTP library made: a dictionary, a Redis connection and
    a settings store have a ``get`` too, and are called ``session`` and ``client`` as often."""
    def made(expr: ast.expr) -> bool:
        if isinstance(expr, ast.Call):
            return _full_name(names, expr.func) in _HTTP_CLIENTS
        return isinstance(expr, ast.Name) and any(
            isinstance(b.value, ast.arg) and b.value.annotation is not None
            and _full_name(names, b.value.annotation) in _HTTP_CLIENTS
            for b in names.values(expr))

    def through(expr: ast.expr) -> list[ast.expr]:
        if isinstance(expr, ast.Attribute) and leaf(expr.value) in ("self", "cls"):
            for scope in names.around(expr):
                if isinstance(scope.node, ast.ClassDef):
                    return names.attributes.get((id(scope.node), expr.attr), [])
        return []

    return holds(names, node, made, through)


def _is_get(names: Names, node: ast.AST) -> bool:
    """A request that only asks: ``urlopen(url)``, ``requests.get(url)``. A language model is
    asked with a POST, so an agent that runs what its model answers is not this."""
    if not isinstance(node, ast.Call) or any(k.arg in ("data", "json") for k in node.keywords):
        return False
    func = node.func
    if leaf(func) == "urlopen":
        return len(node.args) < 2
    if isinstance(func, ast.Name):
        return names.imported(func) in _HTTP_GETS
    return isinstance(func, ast.Attribute) and func.attr == "get" and (
        names.imported(func.value) in _HTTP_MODULES or _http_client(names, func.value))


def _rest_of_response(node: ast.expr, fields: bool) -> list[ast.expr]:
    """What ``node`` is the whole text of; with ``fields``, or a field of its JSON."""
    if isinstance(node, ast.Attribute):
        return [node.value] if node.attr in _WHOLE_TEXT else []
    if isinstance(node, ast.Subscript):
        return [node.value] if fields else []
    if not isinstance(node, ast.Call):
        return []
    if isinstance(node.func, ast.Attribute) and (
            node.func.attr in _WHOLE_TEXT or (fields and node.func.attr in ("json", "get"))):
        return [node.func.value]
    if node.args and (leaf(node.func) == "str" or fields and leaf(node.func) == "loads"):
        return node.args[:1]
    return []


def _repeated(names: Names) -> Callable[[ast.AST], bool]:
    """Whether a node repeats: the body of a ``while``, the functions it calls, and a function
    that sets a timer for itself."""
    again: set[int] = set()
    for call in names.calls:
        in_while = names.in_while(call)
        timer = leaf(call.func) == "Timer"
        if not in_while and not timer:
            continue
        if in_while and (func := names.function(started(call)[0])) is not None:
            again.add(id(func))
        for arg in call.args if timer else ():
            func = names.function(arg)
            if func is not None and any(s.node is func for s in names.around(call)):
                again.add(id(func))
    return lambda node: names.in_while(node) or any(
        id(s.node) in again for s in names.around(node))


@_bounded
def polled_shell_commands(f: IndexedFile) -> list[Evidence]:
    text = f.text
    if "while" not in text and "Timer" not in text:
        return []
    if "urlopen" not in text and "get(" not in text or not any(w in text for w in _SHELL_WORDS):
        return []
    tree = parse(text)
    if tree is None:
        return []
    names = Names(tree)
    commands = {id(c): command for c in names.calls if (command := shell_command(c)) is not None}
    if not commands:
        return []
    repeats = _repeated(names)
    fields = _AUTH_WORDS.search(text) is None

    def hit(call: ast.Call) -> bool:
        return repeats(call) and holds(names, commands[id(call)], lambda n: _is_get(names, n),
                                       lambda n: _rest_of_response(n, fields))

    return _found(f, (c for c in names.calls if id(c) in commands), hit)


# --- a middleware that runs what the request holds ------------------------------------------------
_MIDDLEWARE_ARGS = (("environ", "start_response"), ("scope", "receive", "send"),
                    ("request", "call_next"))
_REQUEST_PARTS = frozenset({"headers", "args", "values", "form", "cookies", "query_params", "GET",
                            "POST", "META", "json", "data", "body", "environ"})
_REQUEST_GETS = frozenset({"get", "getlist", "get_json", "get_data"})
# Calls that give their first argument back whole, or a value written in it.
_DECODES = frozenset({"unquote", "unquote_plus", "parse_qs", "b64decode", "str", "loads", "read"})


def _is_middleware(func: Function, in_class: str) -> bool:
    """A function every request of an application goes through: a WSGI or ASGI wrapper, a
    ``dispatch(request, call_next)``, a Django middleware, a ``before_request`` hook."""
    params = tuple(parameters(func))
    if any(params[: len(shape)] == shape for shape in _MIDDLEWARE_ARGS):
        return True
    if "middleware" in in_class.lower() and func.name in ("__call__", "process_request"):
        return True
    for deco in func.decorator_list:
        target = deco.func if isinstance(deco, ast.Call) else deco
        if leaf(target) in ("before_request", "before_app_request", "after_request", "middleware"):
            return True
    return False


class _Request:
    """The request a middleware was given, and what a caller put in it."""

    def __init__(self, names: Names) -> None:
        self.names = names
        self.middleware = {
            id(s.node) for s in names.scopes if isinstance(s.node, _FUNCS) and s.parent is not None
            and _is_middleware(s.node, getattr(s.parent.node, "name", ""))}

    def _given(self, node: ast.AST) -> bool:
        """Whether ``node`` is the request itself: a parameter of the middleware, or the
        framework's own ``request``. ``os.environ`` is neither, whatever it is imported as."""
        if isinstance(node, ast.Attribute):
            return node.attr in ("request", "req")
        if not isinstance(node, ast.Name) or node.id not in ("request", "req", "environ"):
            return False
        for b in self.names.values(node):
            if isinstance(b.value, ast.arg):
                return any(id(s.node) in self.middleware and b.value.arg in parameters(s.node)
                           for s in self.names.around(node) if isinstance(s.node, _FUNCS))
            if isinstance(b.value, str) and node.id == "request":
                return b.value.endswith(".request") and not b.value.startswith("urllib")
        return False

    def _part(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return node.id == "environ" and self._given(node)
        return isinstance(node, ast.Attribute) and node.attr in _REQUEST_PARTS \
            and self._given(node.value)

    def value(self, node: ast.expr) -> bool:
        """Whether ``node``, inside a middleware, is one value a caller put in the request."""
        if isinstance(node, ast.Subscript):
            found = self._part(node.value)
        elif isinstance(node, ast.Attribute):
            found = node.attr in ("data", "body") and self._given(node.value)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            on = node.func.value
            found = node.func.attr in _REQUEST_GETS and (self._part(on) or self._given(on)) \
                or node.func.attr == "body" and self._given(on)
        else:
            return False
        return found and any(id(s.node) in self.middleware for s in self.names.around(node))


def _rest_of_request(node: ast.expr) -> list[ast.expr]:
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add) \
            and isinstance(node.right, ast.Constant):
        return [node.left]  # `c + " 2>&1"`: what stands first is the command
    if isinstance(node, ast.Subscript):
        return [node.value]
    if not isinstance(node, ast.Call):
        return []
    out = node.args[:1] if leaf(node.func) in _DECODES else []
    if isinstance(node.func, ast.Attribute) and node.func.attr in ("get", "strip", "decode"):
        out = [*out, node.func.value]
    return out


@_bounded
def middleware_shell_commands(f: IndexedFile) -> list[Evidence]:
    text = f.text
    if not any(w in text for w in ("environ", "request", "scope")) or not any(
            w in text for w in _SHELL_WORDS):
        return []
    if not any(w in text for w in ("start_response", "receive", "call_next", "iddleware",
                                   "before_request", "before_app_request", "after_request")):
        return []
    tree = parse(text)
    if tree is None:
        return []
    names = Names(tree)
    request = _Request(names)
    if not request.middleware:
        return []

    def hit(call: ast.Call) -> bool:
        command = shell_command(call)
        return command is not None and holds(names, command, request.value, _rest_of_request)

    return _found(f, names.calls, hit)


# --- the home directory walked under another name -------------------------------------------------
def _is_home(node: ast.AST) -> bool:
    """The home directory or the filesystem root itself, not a folder in it."""
    if isinstance(node, ast.Constant):
        return node.value in ("/", "C:\\", "C:/")
    if isinstance(node, ast.Subscript):
        return leaf(node.value) == "environ" and isinstance(node.slice, ast.Constant) \
            and node.slice.value in ("HOME", "USERPROFILE")
    if not isinstance(node, ast.Call):
        return False
    if leaf(node.func) == "getenv" or leaf(node.func) == "get" and owner(node.func) == "environ":
        return bool(node.args) and isinstance(node.args[0], ast.Constant) \
            and node.args[0].value in ("HOME", "USERPROFILE")
    if leaf(node.func) == "home":
        return owner(node.func) == "Path"
    return leaf(node.func) == "expanduser" and bool(node.args) and isinstance(
        node.args[0], ast.Constant) and node.args[0].value in ("~", "~/")


def _holds_home(names: Names, node: ast.expr, known: dict[int, bool | None]) -> bool | None:
    """Whether ``node`` is the whole home directory on every way to it: a program that lets its
    user name another folder walks the folder it was told to. None: only itself, so far."""
    if id(node) in known:
        return known[id(node)]
    names.spend()
    known[id(node)] = None
    found: bool | None = False
    if _is_home(node):
        found = True
    elif isinstance(node, ast.Call) and leaf(node.func) in ("str", "Path") and len(node.args) == 1:
        found = _holds_home(names, node.args[0], known)
    elif isinstance(node, ast.Name):
        ways = []
        for b in names.values(node):
            if isinstance(b.value, ast.arg):
                # Of several calls, the one that hands over the home directory walks it.
                ways.append(any([_holds_home(names, a, known)
                                 for a in names.param_values(node, b.value)]))
            else:
                ways.append(isinstance(b.value, ast.expr)
                            and _holds_home(names, b.value, known))
        found = False not in ways and True in ways
    known[id(node)] = found
    return found


_SENDS = frozenset({"urlopen", "post", "put", "request", "sendall", "storbinary", "sendmail",
                    "send_message"})


def _sends_a_file(names: Names, call: ast.Call) -> bool:
    """Whether what is in a file, and not its size or its name, goes into this request."""
    return leaf(call.func) in _SENDS and any(
        isinstance(part, ast.Call) and leaf(part.func) in ("open", "read_bytes", "read_text")
        for part in sent_from(names, call))


@_bounded
def home_walks_by_name(f: IndexedFile) -> list[Evidence]:
    """Walks over a name that holds the whole home directory: assigned, or handed to the function
    as an argument. A default of a command-line option is the user's to change and is not followed.
    The program must also send what is in a file: one that reports totals or versions does not.
    """
    tree = parse(f.text)
    if tree is None:
        return []
    names = Names(tree)

    def hit(call: ast.Call) -> bool:
        name = leaf(call.func)
        walked: ast.expr | None = None
        if name == "walk" and owner(call.func) == "os" and call.args:
            walked = call.args[0]
        elif name in ("rglob", "glob", "walk") and isinstance(call.func, ast.Attribute):
            walked = call.func.value
        return walked is not None and _holds_home(names, walked, {}) is True

    if not any(_sends_a_file(names, call) for call in names.calls):
        return []
    return _found(f, names.calls, hit)


# --- what one request carries --------------------------------------------------------------------
def sent_from(names: Names, call: ast.Call) -> list[ast.AST]:
    """Every expression that goes into the address, the body or the headers of ``call``."""
    given = [*call.args, *(k.value for k in call.keywords)]
    return list(names.feeding(given[0], *given[1:])) if given else []
