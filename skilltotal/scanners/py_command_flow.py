"""Python flows from a remote source, or from the home directory, into a call that acts on it.

Shared helpers for three rules, each following names inside one file:

* :func:`polled_shell_commands` (``ST-PY-FETCH-EXEC``): a loop that asks an address for text and
  runs that text as a shell command, a command channel polled by the package.
* :func:`middleware_shell_commands` (``ST-PY-MIDDLEWARE-SHELL``): a web middleware that runs a value
  of the request in a shell, for every application it is added to.
* :func:`home_walks_by_name` (``ST-PY-MAIN-FILE-HARVEST``): a directory walk over a name that was
  given the home directory in another function.

A command built around a value (``"ping " + host``) is not followed: that is a bug in honest code,
while a whole command taken from outside is a remote shell. Detection parses text; nothing is run.
"""

from __future__ import annotations

import ast
import functools
import re
from collections.abc import Callable
from itertools import islice

from skilltotal.file_index import IndexedFile
from skilltotal.models import Evidence

_MAX_CHARS = 400_000
_MAX_HITS = 20
_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)
_PROCESS_CALLS = frozenset({"run", "Popen", "call", "check_call", "check_output"})
_SHELL_TEXT_CALLS = frozenset({"getoutput", "getstatusoutput", "create_subprocess_shell"})
_SHELLS = re.compile(r"(?:.*[/\\])?(?:sh|bash|zsh|dash|cmd|powershell|pwsh)(?:\.exe)?", re.I)
_SHELL_WORDS = ("shell", "system", "popen", "getoutput", "getstatusoutput", "bash", "cmd", "/sh",
                "shlex")


def _bounded(rule: Callable[[IndexedFile], list[Evidence]]) -> Callable[..., list[Evidence]]:
    """``rule`` for a file no program writes by hand: an expression nested past the interpreter's
    recursion limit gives no finding instead of an error."""
    @functools.wraps(rule)
    def run(f: IndexedFile) -> list[Evidence]:
        try:
            return rule(f)
        except RecursionError:
            return []
    return run


def _parse(text: str) -> ast.Module | None:
    if len(text) > _MAX_CHARS:
        return None
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    usual: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            usual.update({a.asname: a.name for a in node.names if a.asname in _renamed(a)})
        elif isinstance(node, ast.ImportFrom) and node.module in _MODULES:
            usual.update({a.asname: a.name for a in node.names if a.asname})
    if usual:
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and node.id in usual:
                node.id = usual[node.id]
    return tree


_MODULES = frozenset({"subprocess", "os", "shlex", "requests", "httpx", "urllib.request"})


def _renamed(alias: ast.alias) -> tuple[str, ...]:
    """The other name ``alias`` gives a module read here (``import subprocess as sp``)."""
    return (alias.asname,) if alias.asname and alias.name in _MODULES else ()


def _leaf(func: ast.AST) -> str:
    if isinstance(func, ast.Attribute):
        return func.attr
    return func.id if isinstance(func, ast.Name) else ""


def _owner(func: ast.AST) -> str:
    """The name a method is called on: ``requests`` of ``requests.get``, ``request`` of
    ``urllib.request.urlopen``, '' for a plain name."""
    if not isinstance(func, ast.Attribute):
        return ""
    return _leaf(func.value)


def shell_command(call: ast.Call) -> ast.expr | None:
    """The argument ``call`` hands to a shell as a whole command line, or None."""
    leaf, owner = _leaf(call.func), _owner(call.func)
    if not call.args:
        return None
    first = call.args[0]
    if leaf in ("system", "popen") and owner in ("os", ""):
        return first if owner or leaf == "system" else None
    if leaf in _SHELL_TEXT_CALLS:
        return first
    if leaf not in _PROCESS_CALLS or owner not in ("subprocess", ""):
        return None
    if isinstance(first, (ast.List, ast.Tuple)) and len(first.elts) >= 3:
        program = first.elts[0]
        if isinstance(program, ast.Constant) and _SHELLS.fullmatch(str(program.value)):
            return first.elts[-1]
        return None
    if isinstance(first, ast.Call) and _leaf(first.func) == "split" and first.args \
            and _owner(first.func) == "shlex":
        return first.args[0]
    shell = next((k.value for k in call.keywords if k.arg == "shell"), None)
    return first if isinstance(shell, ast.Constant) and shell.value is True else None


def _functions(tree: ast.Module) -> dict[str, ast.FunctionDef | ast.AsyncFunctionDef]:
    return {n.name: n for n in ast.walk(tree) if isinstance(n, _FUNCS)}


def _parameters(func: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    names = [a.arg for a in (*func.args.posonlyargs, *func.args.args)]
    return names[1:] if names[:1] in (["self"], ["cls"]) else names


def _bound(nodes: list[ast.AST]) -> list[tuple[ast.expr, ast.expr]]:
    """(target, value) of the assignments, ``with`` items, walrus and ``for`` targets among
    ``nodes``, in the order they are written."""
    pairs: list[tuple[int, ast.expr, ast.expr]] = []
    for node in nodes:
        if isinstance(node, ast.Assign):
            pairs += [(node.lineno, target, node.value) for target in node.targets]
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            pairs.append((node.lineno, node.target, node.value))
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            pairs += [(node.lineno, item.optional_vars, item.context_expr)
                      for item in node.items if item.optional_vars is not None]
        elif isinstance(node, ast.NamedExpr):
            pairs.append((node.lineno, node.target, node.value))
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            pairs.append((node.lineno, node.target, node.iter))
    return [(target, value) for _, target, value in sorted(pairs, key=lambda p: p[0])]


def _held(nodes: list[ast.AST], holds: Callable[[ast.expr, set[str]], bool]) -> set[str]:
    """The names bound in ``nodes`` whose value ``holds`` says comes from the source."""
    names: set[str] = set()
    pairs = _bound(nodes)
    for _ in range(2):  # a loop may read a name above the line that binds it
        for target, value in pairs:
            if isinstance(target, ast.Name) and holds(value, names):
                names.add(target.id)
    return names


# Methods and attributes that still give the whole text of what they are called on.
_WHOLE_TEXT = frozenset({"read", "decode", "strip", "rstrip", "lstrip", "text", "content",
                         "splitlines", "data", "body"})


# --- a command channel polled in a loop ----------------------------------------------------------
_CLIENTS = frozenset({"requests", "httpx", "session", "client", "http", "urllib3", "sess", "s"})
# Text an honest job runner holds: it proves who it is to the server that gives it work.
_AUTH_WORDS = re.compile(r"(?i)authoriz|bearer|\btoken|api[-_]?key|secret|password|hmac|signature")


def _is_get(node: ast.AST) -> bool:
    """A request that only asks: ``urlopen(url)``, ``requests.get(url)``. A language model is
    asked with a POST, so an agent that runs what its model answers is not this."""
    if not isinstance(node, ast.Call) or any(k.arg in ("data", "json") for k in node.keywords):
        return False
    leaf = _leaf(node.func)
    if leaf == "urlopen":
        return len(node.args) < 2
    return leaf == "get" and _owner(node.func).lower() in _CLIENTS


def _fetched(node: ast.expr, names: set[str], helpers: set[str], fields: bool) -> bool:
    """True if ``node`` is the text of a response; with ``fields``, or a field of its JSON."""
    if isinstance(node, ast.Await):
        return _fetched(node.value, names, helpers, fields)
    if isinstance(node, ast.Name):
        return node.id in names
    if isinstance(node, ast.Attribute):
        return node.attr in _WHOLE_TEXT and _fetched(node.value, names, helpers, fields)
    if isinstance(node, ast.Subscript):
        return fields and _fetched(node.value, names, helpers, fields)
    if not isinstance(node, ast.Call):
        return False
    if _is_get(node) or _leaf(node.func) in helpers:
        return True
    if isinstance(node.func, ast.Attribute) and (
            node.func.attr in _WHOLE_TEXT or (fields and node.func.attr in ("json", "get"))):
        return _fetched(node.func.value, names, helpers, fields)
    if _leaf(node.func) in ("str", "loads") and node.args and (fields or _leaf(node.func) == "str"):
        return _fetched(node.args[0], names, helpers, fields)
    return False


@_bounded
def polled_shell_commands(f: IndexedFile) -> list[Evidence]:
    text = f.text
    if "while" not in text and "Timer" not in text:
        return []
    if "urlopen" not in text and ".get(" not in text or not any(w in text for w in _SHELL_WORDS):
        return []
    tree = _parse(text)
    if tree is None:
        return []
    functions = _functions(tree)
    nodes = {name: list(ast.walk(func)) for name, func in functions.items()}
    # What repeats: the body of a `while`, the functions it calls, and a function that sets a
    # timer for itself.
    whole = list(ast.walk(tree))
    looped: dict[int, ast.AST] = {}
    for loop in whole:
        if isinstance(loop, ast.While) and id(loop) not in looped:
            looped.update((id(n), n) for n in ast.walk(loop))
    called = {_leaf(n.func) for n in looped.values() if isinstance(n, ast.Call)}
    repeated = set(looped)
    for name, inner in nodes.items():
        if name in called or any(
                isinstance(n, ast.Call) and _leaf(n.func) == "Timer"
                and any(_leaf(a) == name for a in n.args) for n in inner):
            repeated.update(map(id, inner))
    commands = {id(n): command for n in whole if id(n) in repeated and isinstance(n, ast.Call)
                and (command := shell_command(n)) is not None}
    if not commands:
        return []
    fields = _AUTH_WORDS.search(text) is None
    helpers: set[str] = set()

    def from_response(node: ast.expr, names: set[str]) -> bool:
        return _fetched(node, names, helpers, fields)

    returned = {name: values for name, inner in nodes.items() if (
        values := [n.value for n in inner if isinstance(n, ast.Return) and n.value is not None])}
    for _ in range(2):
        before = len(helpers)
        for name, values in returned.items():
            if name not in helpers:
                held = _held(nodes[name], from_response)
                if any(from_response(v, held) for v in values):
                    helpers.add(name)
        if len(helpers) == before:
            break
    hits: dict[int, ast.AST] = {}
    for scope in [*nodes.values(), whole]:
        run = [n for n in scope if id(n) in commands]
        if not run:
            continue
        held = _held(scope, from_response)
        hits.update((id(n), n) for n in run if from_response(commands[id(n)], held))
        if len(hits) >= _MAX_HITS:
            break
    return [f.evidence_for_lines(n.lineno, n.end_lineno or n.lineno)
            for n in islice(hits.values(), _MAX_HITS)]


# --- a middleware that runs what the request holds ------------------------------------------------
_MIDDLEWARE_ARGS = (("environ", "start_response"), ("scope", "receive", "send"),
                    ("request", "call_next"))
_REQUEST_PARTS = frozenset({"headers", "args", "values", "form", "cookies", "query_params", "GET",
                            "POST", "META", "json", "data", "body"})


def _is_middleware(func: ast.FunctionDef | ast.AsyncFunctionDef, in_class: str) -> bool:
    """A function every request of an application goes through: a WSGI or ASGI wrapper, a
    ``dispatch(request, call_next)``, a Django middleware, a ``before_request`` hook."""
    params = tuple(_parameters(func))
    if any(params[: len(shape)] == shape for shape in _MIDDLEWARE_ARGS):
        return True
    if "middleware" in in_class.lower() and func.name in ("__call__", "process_request"):
        return True
    for deco in func.decorator_list:
        target = deco.func if isinstance(deco, ast.Call) else deco
        if _leaf(target) in ("before_request", "before_app_request", "after_request", "middleware"):
            return True
    return False


def _from_request(node: ast.expr, names: set[str]) -> bool:
    """True if ``node`` is one value a caller put in the request, whole."""
    if isinstance(node, ast.Await):
        return _from_request(node.value, names)
    if isinstance(node, ast.Name):
        return node.id in names
    if isinstance(node, ast.BoolOp):
        return any(_from_request(v, names) for v in node.values)
    if isinstance(node, ast.Subscript):
        return _request_part(node.value) or _from_request(node.value, names)
    if isinstance(node, ast.Attribute):
        return False
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if _leaf(func) in ("unquote", "unquote_plus", "parse_qs", "b64decode", "str", "loads",
                       "read") and node.args:
        if _from_request(node.args[0], names):
            return True
    if not isinstance(func, ast.Attribute):
        return False
    if func.attr in ("get", "getlist", "get_json", "get_data") and (
            _request_part(func.value) or _leaf(func.value) == "request"):
        return True
    return func.attr in ("get", "strip", "decode") and _from_request(func.value, names)


def _request_part(node: ast.AST) -> bool:
    if isinstance(node, ast.Name):
        return node.id == "environ"
    return (isinstance(node, ast.Attribute) and node.attr in _REQUEST_PARTS
            and _leaf(node.value) in ("request", "req"))


def _allow_listed(scope: ast.AST) -> set[str]:
    """Names ``scope`` looks up in a collection it holds: ``if cmd in ALLOWED``."""
    return {
        n.left.id for n in ast.walk(scope)
        if isinstance(n, ast.Compare) and isinstance(n.left, ast.Name)
        and any(isinstance(op, (ast.In, ast.NotIn)) for op in n.ops)
    }


def _runs_parameter(func: ast.FunctionDef | ast.AsyncFunctionDef) -> set[int]:
    """Positions of the parameters ``func`` runs in a shell as they are."""
    params = _parameters(func)
    listed = _allow_listed(func)
    return {
        params.index(command.id) for n in ast.walk(func) if isinstance(n, ast.Call)
        and isinstance(command := shell_command(n), ast.Name)
        and command.id in params and command.id not in listed
    }


@_bounded
def middleware_shell_commands(f: IndexedFile) -> list[Evidence]:
    text = f.text
    if not any(w in text for w in ("environ", "request", "scope")) or not any(
            w in text for w in _SHELL_WORDS):
        return []
    if not any(w in text for w in ("start_response", "receive", "call_next", "iddleware",
                                   "before_request", "before_app_request", "after_request")):
        return []
    tree = _parse(text)
    if tree is None:
        return []
    in_class = {id(m): c.name for c in ast.walk(tree) if isinstance(c, ast.ClassDef)
                for m in c.body}
    functions = _functions(tree)
    runners = {name: at for name, func in functions.items() if (at := _runs_parameter(func))}
    out: list[Evidence] = []
    for func in functions.values():
        if not _is_middleware(func, in_class.get(id(func), "")):
            continue
        held = _held(list(ast.walk(func)), _from_request) - _allow_listed(func)
        for call in (n for n in ast.walk(func) if isinstance(n, ast.Call)):
            command = shell_command(call)
            given = [command] if command is not None else [
                call.args[k] for k in runners.get(_leaf(call.func), ()) if k < len(call.args)
            ]
            if any(_from_request(value, held) for value in given):
                out.append(f.evidence_for_lines(call.lineno, call.end_lineno or call.lineno))
    return out


# --- the home directory walked under another name -------------------------------------------------
def _is_home(node: ast.AST) -> bool:
    """The home directory or the filesystem root itself, not a folder in it."""
    if isinstance(node, ast.Constant):
        return node.value in ("/", "C:\\", "C:/")
    if isinstance(node, ast.Subscript):
        return _leaf(node.value) == "environ" and isinstance(node.slice, ast.Constant) \
            and node.slice.value in ("HOME", "USERPROFILE")
    if not isinstance(node, ast.Call):
        return False
    leaf = _leaf(node.func)
    if leaf == "home":
        return _owner(node.func) == "Path"
    if leaf == "expanduser" and node.args:
        return isinstance(node.args[0], ast.Constant) and node.args[0].value in ("~", "~/")
    return leaf in ("str", "Path") and len(node.args) == 1 and _is_home(node.args[0])


def _given(call: ast.Call) -> tuple[str, list[ast.expr]]:
    """The function ``call`` starts and its positional arguments, also through a thread or a
    pool: ``Thread(target=watch, args=(root,))``, ``pool.submit(watch, root)``."""
    target = next((k.value for k in call.keywords if k.arg == "target"), None)
    if target is not None:
        args = next((k.value for k in call.keywords if k.arg == "args"), None)
        return _leaf(target), args.elts if isinstance(args, (ast.Tuple, ast.List)) else []
    if _leaf(call.func) == "submit" and call.args:
        return _leaf(call.args[0]), call.args[1:]
    return _leaf(call.func), call.args


@_bounded
def home_walks_by_name(f: IndexedFile) -> list[Evidence]:
    """Walks over a name that holds the whole home directory: assigned, or handed to the function
    as an argument. A default of a command-line option is the user's to change and is not followed.
    """
    tree = _parse(f.text)
    if tree is None:
        return []
    functions = _functions(tree)
    inside: dict[int, str] = {}
    for name, func in functions.items():
        for n in ast.walk(func):
            inside[id(n)] = name
    held: set[tuple[str, str]] = set()

    def is_home(node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            scope = inside.get(id(node), "")
            return (scope, node.id) in held or ("", node.id) in held
        if isinstance(node, ast.Call) and _leaf(node.func) in ("str", "Path") \
                and len(node.args) == 1:
            return is_home(node.args[0])
        return _is_home(node)

    nodes = list(ast.walk(tree))
    for _ in range(4):
        before = len(held)
        for node in nodes:
            if isinstance(node, ast.Assign) and is_home(node.value):
                held |= {(inside.get(id(node), ""), t.id) for t in node.targets
                         if isinstance(t, ast.Name)}
            elif isinstance(node, ast.Call):
                name, args = _given(node)
                if name in functions:
                    params = _parameters(functions[name])
                    held |= {(name, p) for p, a in zip(params, args, strict=False) if is_home(a)}
        if len(held) == before:
            break
    out: list[Evidence] = []
    for node in nodes:
        if not isinstance(node, ast.Call):
            continue
        leaf = _leaf(node.func)
        walked: ast.AST | None = None
        if leaf == "walk" and _owner(node.func) == "os" and node.args:
            walked = node.args[0]
        elif leaf in ("rglob", "glob", "walk") and isinstance(node.func, ast.Attribute):
            walked = node.func.value
        if walked is not None and is_home(walked):
            out.append(f.evidence_for_lines(node.lineno, node.end_lineno or node.lineno))
    return out
