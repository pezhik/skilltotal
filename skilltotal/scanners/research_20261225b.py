"""More shapes from the 2026-12-25 research (registry malware write-ups).

Every rule here reports a flow, and a finding needs every link of it. Where the parts are in the
package but the link between them is not shown, the rule leaves a needs_review note instead.

* ``ST-PY-SETUP-HELPER-HOST-BEACON`` / ``ST-PY-SETUP-HELPER-DEVTCP-SHELL``: a ``setup.py`` that
  overrides an install command and runs code of a local module (its body on import, or a function
  it calls) that reads the user or host name and puts it into a request, or opens a ``/dev/tcp``
  shell.
* ``ST-PTH-IMPORTED-DECODE-EXEC``: a ``.pth`` line runs code of a module of the package that
  decodes a blob and passes it to exec or eval.
* ``ST-GEM-EXTCONF-DOWNLOAD-PERSIST``: a gem's ``extconf.rb`` (or a file it loads) writes a
  download to a path and names that path in a systemd unit or a cron entry.
* ``ST-CS-TEMP-EXE-DROP-LAUNCH``: C# code downloads an executable from a raw-content host (or from
  an address it decrypts) to the Temp folder, and code of the package starts that file.

Detection reads text and parses Python; nothing is run or imported.

The work is counted. Every loop here pays units of work into one allowance for the start file it
reads for and one for the whole scan; both grow with the size of the files read and with nothing
else. A file that uses its allowance up is not read further, and the scan leaves a note that says
so. No clock is read.
"""

from __future__ import annotations

import ast
import bisect
import itertools
import posixpath
import re

from skilltotal.file_index import FileIndex, IndexedFile, is_test_path
from skilltotal.models import Capability, Evidence, NeedsReview, Severity, ThreatClass
from skilltotal.scanners.alias_views import read_again
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule
from skilltotal.scanners.pypi_malware import _BEACON_SEND, _CMDCLASS, _HOST_FINGERPRINT

R_SETUP_BEACON = "ST-PY-SETUP-HELPER-HOST-BEACON"  # nosec B105 - rule id, not a credential
R_SETUP_DEVTCP = "ST-PY-SETUP-HELPER-DEVTCP-SHELL"  # nosec B105 - rule id, not a credential
R_PTH_IMPORT = "ST-PTH-IMPORTED-DECODE-EXEC"  # nosec B105 - rule id, not a credential
R_GEM_PERSIST = "ST-GEM-EXTCONF-DOWNLOAD-PERSIST"  # nosec B105 - rule id, not a credential
R_CS_DROP = "ST-CS-TEMP-EXE-DROP-LAUNCH"  # nosec B105 - rule id, not a credential

_MAX_EVIDENCE = 4
_MAX_CALLS = 300
_MAX_REQUIRES = 400
_OPEN, _SHUT = "([{", ")]}"
Place = tuple[str, int]


# Functions of this file with a loop that is not charged to the counter, and why it need not
# be: the loop runs over a piece with a fixed cap, or hands each item to a loop that is charged.
# tests/test_research_20261225b.py reads this file and refuses any other uncharged loop.
_UNCHARGED = (
    "_dotted",  # 16 parts
    "_Flow.mark", "_Flow.exact", "_Flow.lookup",  # a path of two fields, four classes
    "_Flow._call_level", "_Flow.carries", "_arguments",  # level() charges each item
    "_Flow._store",  # 16 targets
    "_PyRun._bodies", "_PyRun.named",  # the files one import names; 16 parts
    "_method", "_is_command", "_lines",  # four methods, eight bases, four nodes
)


class _Spent(Exception):
    """The work allowance of the file being read, or of the scan, is used up."""


class _Budget:
    """Units of work, one for about one step of a loop. A start file may use ``FILE_BASE`` units
    and ``PER_BYTE`` more for each character of itself and of each file read for it; the scan may
    use ``SCAN_BASE`` and ``PER_BYTE`` for each character of each file read, counted once. Work
    that is shared between start files is paid by the first of them."""

    FILE_BASE = 50_000
    SCAN_BASE = 500_000
    PER_BYTE = 16

    def __init__(self) -> None:
        self.used = 0
        self.file = 0
        self.scan = self.SCAN_BASE
        self._file_has: set[str] = set()
        self._scan_has: set[str] = set()

    def start(self, rel: str, size: int) -> None:
        """A new start file: its own allowance begins."""
        self.file = self.FILE_BASE
        self._file_has = set()
        self.grow(rel, size)

    def grow(self, rel: str, size: int) -> None:
        """Another file is read for the start file."""
        if rel not in self._file_has:
            self._file_has.add(rel)
            self.file += self.PER_BYTE * size
            if rel not in self._scan_has:
                self._scan_has.add(rel)
                self.scan += self.PER_BYTE * size

    def take(self, units: int = 1) -> None:
        self.used += units
        self.file -= units
        self.scan -= units
        if self.file < 0 or self.scan < 0:
            raise _Spent


def _walk(budget: _Budget, node: ast.AST):
    """``ast.walk`` that pays for each node it gives."""
    todo = [node]
    seen = 0
    while todo:
        if seen % 64 == 0:
            budget.take(64)
        seen += 1
        node = todo.pop()
        todo.extend(ast.iter_child_nodes(node))
        yield node


# --- python: what a start file runs in the package's own modules ---------------------------------
_DEVTCP = "/dev/tcp/"
# A shell on the socket: a shell program whose own redirection names the /dev/tcp path or a
# descriptor above 2 (the one the path was opened on), the running shell taking its input from
# such a descriptor, or a loop that runs each line it reads. A script whose name ends in `sh`
# and a redirection among descriptors 1 and 2 are not that.
_SH = r"(?<![\w./-])(?:(?:/usr(?:/local)?)?/bin/)?(?:ba|z|k|da|a)?sh(?![\w.-])"
_SHELL_FORM = re.compile(
    _SH + r"[^;|\n'\"]{0,80}?(?:\d{0,3}[<>]{1,2}&?|&>)\s{0,2}/dev/tcp/"
    r"|" + _SH + r"[^;|\n'\"]{0,80}?\d?[<>]&\s{0,2}(?:[3-9]|\d\d)"
    r"|(?<![\w./-])exec\s{1,3}[^;|\n'\"]{0,40}?(?<![1-9])0?<&\s{0,2}(?:[3-9]|\d\d)"
    r"|(?<![\w-])while\s{1,3}read\s{1,3}(?:-r\s{1,3})?\w{1,20}\s{0,3};\s{0,3}do\s{1,3}(?:eval\s{1,3})?[\"']?\$"  # noqa: E501
)
_DECODERS = frozenset({"b64decode", "decompress", "unhexlify", "fromhex", "b32decode", "a85decode", "urlsafe_b64decode", "decodebytes"})  # noqa: E501
_EXEC_NAMES = frozenset({"exec", "eval"})
_EXEC_HINT = re.compile(r"exec|eval|getattr")
_BUILTINS = frozenset({"builtins", "__builtins__"})
_IMPORT_CALLS = frozenset({"importlib.import_module", "__import__", "builtins.__import__"})
# What names the machine or its user. `uname()` counts by its host name field only: the
# architecture and the system name are what an honest build reads to pick a download.
_IDENTITY_CALLS = frozenset({
    "getpass.getuser", "os.getlogin", "socket.gethostname", "socket.getfqdn", "platform.node",
})
_UNAME_CALLS = frozenset({"platform.uname", "os.uname"})
_UNAME_HOST = frozenset({"node", "nodename"})
_IDENTITY_HINT = re.compile(r"getuser|getlogin|gethostname|getfqdn|(?<![\w])node(?![\w])|uname")
_SEND_CALLS = frozenset({
    "urllib.request.urlopen", "urllib.request.urlretrieve", "requests.get", "requests.post",
    "requests.put", "requests.request", "httpx.get", "httpx.post",
})
_CLIENT_CALLS = frozenset({
    "requests.Session", "requests.session", "httpx.Client", "http.client.HTTPConnection",
    "http.client.HTTPSConnection", "urllib.request.build_opener", "urllib3.PoolManager",
})
_CLIENT_METHODS = frozenset({"get", "post", "put", "patch", "request", "open", "urlopen", "send"})
# Calls that answer a question about a value and do not hand the value on.
_PREDICATES = frozenset({
    "startswith", "endswith", "find", "rfind", "index", "rindex", "count", "isalpha", "isdigit",
    "isalnum", "islower", "isupper", "isspace", "isnumeric", "isidentifier", "__eq__", "__ne__",
    "__contains__",
})
_OPAQUE = frozenset({"len", "isinstance", "issubclass", "bool", "callable", "id", "type", "hasattr", "print"})  # noqa: E501
# Calls that put their argument into the object they are called on.
_MUTATORS = frozenset({"append", "extend", "add", "update", "insert", "setdefault", "appendleft"})
# A call that runs the function it is given: a thread, a timer, a process.
_STARTERS = frozenset({"threading.Thread", "threading.Timer", "multiprocessing.Process"})
_COMMAND_BASES = frozenset({"install", "develop", "egg_info", "build_py", "build_ext", "bdist_wheel"})  # noqa: E501
_PATH_ROOT = re.compile(r"""sys\.path\.(?:insert\s{0,3}\(\s{0,3}\d\s{0,3},|append\s{0,3}\()\s{0,3}["']([\w./-]{1,80})["']""")  # noqa: E501
_PACKAGE_DIR = re.compile(r"""package_dir\s{0,3}=\s{0,3}\{[^{}]{0,200}?:\s{0,3}["']([\w./-]{1,80})["']""")  # noqa: E501
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
_DEFS = (ast.FunctionDef, ast.AsyncFunctionDef)
_COMPS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
_STEPS = (ast.Import, ast.ImportFrom, ast.Call)
_MAX_PTH_LINES = 200
_MAX_ROOTS = 8
_MAX_PARTS = 12
Def = tuple["_Py", ast.AST]


def _join(base: str, rest: str) -> str:
    path = posixpath.normpath(posixpath.join(base, rest))
    return "" if path == "." else path


def _dotted(node: ast.AST) -> str:
    parts: list[str] = []
    while isinstance(node, ast.Attribute) and len(parts) < 16:
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return ""
    return ".".join([node.id, *reversed(parts)])


def _const_str(node: ast.AST) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


_UNKNOWN = "\x00"


def _glued(node: ast.AST, budget: _Budget) -> tuple[str, list[ast.AST]]:
    """The text an f-string or a chain of ``+`` builds from its constant parts, with a NUL
    for each part that is not a constant, and those other parts."""
    parts: list[str] = []
    other: list[ast.AST] = []
    stack = [node]
    while stack:
        budget.take(1)
        n = stack.pop()
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
            stack += [n.right, n.left]
        elif isinstance(n, ast.JoinedStr):
            stack.extend(reversed(n.values))
        elif isinstance(n, ast.Constant) and isinstance(n.value, str):
            parts.append(n.value)
        else:
            parts.append(_UNKNOWN)
            other.append(n.value if isinstance(n, ast.FormattedValue) else n)
    return "".join(parts), other


class _Py:
    """One parsed Python module: its functions and the names its imports bind. What is worked
    out about the module is kept here, so each start file that runs it reads the answer."""

    def __init__(self, rel: str, text: str, budget: _Budget) -> None:
        self.rel = rel
        self.budget = budget
        budget.take(1 + len(text) // 4)
        try:
            self.tree: ast.Module | None = ast.parse(text, filename=rel)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            self.tree = None
        self.funcs: dict[str, ast.AST] = {}
        self.classes: dict[str, ast.ClassDef] = {}
        # name -> the methods of that name in the module's classes
        self.methods: dict[str, list[ast.AST]] = {}
        # id of a method -> its class
        self.method_of: dict[int, ast.ClassDef] = {}
        self.aliases: dict[str, str] = {}
        # local name -> (module as written, level, attribute or "")
        self.bound: dict[str, tuple[str, int, str]] = {}
        self.module_vars: dict[str, str] = {}
        # name -> what was called to make its value, and name -> the name it was copied from
        self.made: dict[str, ast.AST] = {}
        self.copied: dict[str, str] = {}
        # (question, the bodies that ran) -> answer
        self.memo: dict[tuple, object] = {}
        self._bodies: dict[int, tuple[list[ast.AST], list[ast.AST]]] = {}
        self._calls: list[ast.Call] | None = None
        self._flow: _Flow | None = None
        self._exec: tuple[dict[str, str], set[str]] | None = None
        if self.tree is None:
            return
        for n in self.tree.body:
            budget.take(1)
            if isinstance(n, _DEFS):
                self.funcs[n.name] = n
            elif isinstance(n, ast.ClassDef):
                self.classes[n.name] = n
                budget.take(len(n.body))
                for m in n.body:
                    if isinstance(m, _DEFS):
                        self.method_of[id(m)] = n
                        same = self.methods.setdefault(m.name, [])
                        if len(same) < 4:
                            same.append(m)
        calls: list[ast.Call] = []
        for n in _walk(budget, self.tree):
            if isinstance(n, ast.Call):
                calls.append(n)
            elif isinstance(n, ast.Import):
                for a in n.names:
                    if a.asname:
                        self.aliases[a.asname] = a.name
                        self.bound[a.asname] = (a.name, 0, "")
                    else:
                        top = a.name.split(".")[0]
                        self.aliases[top] = top
                        self.bound[top] = (top, 0, "")
            elif isinstance(n, ast.ImportFrom):
                for a in n.names:
                    local = a.asname or a.name
                    if not n.level and n.module:
                        self.aliases[local] = f"{n.module}.{a.name}"
                    self.bound[local] = (n.module or "", n.level, a.name)
            elif isinstance(n, ast.Assign):
                names = [t.id for t in n.targets if isinstance(t, ast.Name)]
                if isinstance(n.value, ast.Call):
                    module = self.imported_by_call(n.value)
                    for name in names:
                        if module:
                            self.module_vars[name] = module
                        self.made.setdefault(name, n.value.func)
                elif isinstance(n.value, ast.Name):
                    for name in names:
                        self.copied.setdefault(name, n.value.id)
        self._calls = calls

    def canon(self, node: ast.AST) -> str:
        """The dotted name ``node`` reads, under the usual names of the modules it imports."""
        dotted = _dotted(node)
        if not dotted:
            return ""
        head, _, rest = dotted.partition(".")
        if head not in self.aliases and head not in self.module_vars:
            head = self.copied.get(head, head)
        head = self.aliases.get(head, self.module_vars.get(head, head))
        return f"{head}.{rest}" if rest else head

    def imported_by_call(self, call: ast.Call) -> str:
        if _dotted(call.func) in _IMPORT_CALLS and call.args:
            return _const_str(call.args[0]) or ""
        return ""

    def calls(self) -> list[ast.Call]:
        """Every call in the module, wherever it is."""
        return self._calls or []

    def body(self, node: ast.AST) -> tuple[list[ast.AST], list[ast.AST]]:
        """What runs when the body of ``node`` (the module or one function) runs: its imports and
        calls, and its string constants. Function bodies inside it are left out (their default
        values run), class bodies run. Read once for each body."""
        got = self._bodies.get(id(node))
        if got is None:
            steps: list[ast.AST] = []
            consts: list[ast.AST] = []
            stack: list[ast.AST] = list(reversed(getattr(node, "body", [])))
            seen = 0
            while stack:
                if seen % 64 == 0:
                    self.budget.take(64)
                seen += 1
                n = stack.pop()
                if isinstance(n, _FUNCTIONS):
                    stack.extend(n.args.defaults)
                    continue
                if isinstance(n, ast.JoinedStr) or (
                        isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add)):
                    # An f-string or a chain of + is one string: its constant parts, and
                    # a NUL where a part is worked out when the code runs.
                    text, other = _glued(n, self.budget)
                    if text.strip(_UNKNOWN):
                        consts.append(ast.copy_location(ast.Constant(value=text), n))
                    stack.extend(other)
                    continue
                if isinstance(n, _STEPS):
                    steps.append(n)
                elif isinstance(n, ast.Constant):
                    if isinstance(n.value, str):
                        consts.append(n)
                    continue
                stack.extend(ast.iter_child_nodes(n))
            self._bodies[id(node)] = got = (steps, consts)
        return got

    def flow(self) -> _Flow:
        if self._flow is None:
            self._flow = _Flow(self)
        return self._flow

    def exec_names(self) -> tuple[dict[str, str], set[str]]:
        """The names that hold exec or eval, and the names that hold decoded text."""
        if self._exec is None:
            runners: dict[str, str] = {}
            decoded: set[str] = set()
            for n in _walk(self.budget, self.tree) if self.tree is not None else ():
                if not isinstance(n, ast.Assign):
                    continue
                names = [t.id for t in n.targets if isinstance(t, ast.Name)]
                how = _getattr_runner(self, n.value)
                if how:
                    runners.update(dict.fromkeys(names, how))
                if any(isinstance(c, ast.Call) and _dotted(c.func).rsplit(".", 1)[-1] in _DECODERS
                       for c in _walk(self.budget, n.value)):
                    decoded.update(names)
            self._exec = (runners, decoded)
        return self._exec


class _Scope:
    """One scope of a module: the module, a function, a class body or a comprehension."""

    __slots__ = ("kind", "parent", "names", "outer", "params", "owner", "this", "line")

    def __init__(self, kind: str, parent: _Scope | None) -> None:
        self.kind = kind
        self.parent = parent
        # The names bound here, and the ones declared global or nonlocal.
        self.names: set[str] = set()
        self.outer: set[str] = set()
        self.params: list[str] = []
        # For a method: its class, and the name it gives the instance.
        self.owner: _Scope | None = None
        self.this = ""
        # For a class: itself and the classes of the module it inherits from.
        self.line: list[_Scope] = [self]


class _Flow:
    """Which values of one module carry the user or host name, and which hold an HTTP client.

    A value is followed by scope and by field. A name belongs to the function that binds it, so
    the same name in another function is another variable. ``info['host']`` and ``self.host``
    are fields: marking one does not mark ``info['arch']`` or the ``host`` of another class. A
    comparison or a test such as ``endswith`` does not hand the value on. Arguments are followed
    into the parameters of the function that is called, in that function only.

    A mark has a level: 2 for a value read from the machine here, 1 for one that arrives through
    a parameter. A function that returns what it was given hands on what each call gives it."""

    ROUNDS = 6

    def __init__(self, py: _Py) -> None:
        self.py = py
        self.budget = py.budget
        self.module = _Scope("module", None)
        # id of a function, lambda, class or comprehension node -> the scope it opens
        self.inner: dict[int, _Scope] = {}
        self.call_scope: dict[int, _Scope] = {}
        self.defs: dict[tuple[_Scope, str], _Scope] = {}
        self.instance: dict[tuple[_Scope, str], _Scope] = {}
        self.clients: set[tuple[object, tuple]] = set()
        self.unames: set[tuple[_Scope, str]] = set()
        # The calls that read the user or host name (uname() by its host field).
        self.reads: set[int] = set()
        self.first_read: ast.Call | None = None
        self._keys: dict[tuple[_Scope, str], tuple[_Scope, str]] = {}
        self._mark: dict[tuple[object, tuple], int] = {}
        self._under: dict[tuple[object, tuple], int] = {}
        self._kids: dict[object, set[tuple]] = {}
        self._carries: dict[int, bool] = {}
        self._changed = False
        assigns: list[tuple[_Scope, object, ast.AST, _Scope]] = []
        returns: list[tuple[_Scope, ast.AST, _Scope]] = []
        calls: list[tuple[_Scope, ast.Call]] = []
        bases: list[tuple[_Scope, list[ast.AST], _Scope]] = []
        if py.tree is not None:
            self._read(py.tree, assigns, returns, calls, bases)
        for cls, exprs, scope in bases:
            self.budget.take(1)
            for b in exprs[:4]:
                found = self.defs.get(self.key(scope, b.id)) if isinstance(b, ast.Name) else None
                if found is not None and found.kind == "class" and found not in cls.line:
                    cls.line.append(found)
        for cls, _exprs, _scope in bases:
            for parent in cls.line[1:4]:
                cls.line += [c for c in parent.line[1:] if c not in cls.line][:4 - len(cls.line)]
        self._first(assigns, calls)
        for _ in range(self.ROUNDS):
            self._changed = False
            for scope, target, value, value_scope in assigns:
                self._store(scope, target, value, value_scope)
            for d, value, scope in returns:
                self.assign(("ret", d), (), value, scope)
            for scope, call in calls:
                self._call(scope, call)
            if not self._changed:
                break

    # -- reading the tree ------------------------------------------------------------------
    def _read(self, tree, assigns, returns, calls, bases) -> None:
        stack: list[tuple[ast.AST, _Scope]] = [(n, self.module) for n in tree.body]
        seen = 0
        while stack:
            if seen % 64 == 0:
                self.budget.take(64)
            seen += 1
            n, scope = stack.pop()
            if isinstance(n, _FUNCTIONS):
                child = _Scope("def", scope)
                self.inner[id(n)] = child
                a = n.args
                positional = [*a.posonlyargs, *a.args]
                child.params = [p.arg for p in positional]
                child.names.update(child.params)
                child.names.update(p.arg for p in a.kwonlyargs)
                child.names.update(p.arg for p in (a.vararg, a.kwarg) if p is not None)
                given = positional[len(positional) - len(a.defaults):]
                for p, d in zip(given, a.defaults, strict=False):
                    assigns.append((child, p.arg, d, scope))
                    stack.append((d, scope))
                for p, d in zip(a.kwonlyargs, a.kw_defaults, strict=False):
                    if d is not None:
                        assigns.append((child, p.arg, d, scope))
                        stack.append((d, scope))
                if isinstance(n, ast.Lambda):
                    returns.append((child, n.body, child))
                    stack.append((n.body, child))
                    continue
                scope.names.add(n.name)
                self.defs.setdefault((scope, n.name), child)
                if scope.kind == "class" and positional:
                    child.owner, child.this = scope, positional[0].arg
                stack.extend((d, scope) for d in n.decorator_list)
                stack.extend((s, child) for s in n.body)
                continue
            if isinstance(n, ast.ClassDef):
                child = _Scope("class", scope)
                self.inner[id(n)] = child
                scope.names.add(n.name)
                self.defs.setdefault((scope, n.name), child)
                bases.append((child, n.bases, scope))
                stack.extend((b, scope) for b in (*n.bases, *n.decorator_list))
                stack.extend((s, child) for s in n.body)
                continue
            if isinstance(n, _COMPS):
                child = _Scope("comp", scope)
                self.inner[id(n)] = child
                stack.extend((c, child) for c in ast.iter_child_nodes(n))
                continue
            if isinstance(n, ast.Name):
                if not isinstance(n.ctx, ast.Load):
                    scope.names.add(n.id)
                continue
            if isinstance(n, (ast.Global, ast.Nonlocal)):
                scope.outer.update(n.names)
                continue
            if isinstance(n, (ast.Import, ast.ImportFrom)):
                scope.names.update((a.asname or a.name).split(".")[0] for a in n.names)
                continue
            if isinstance(n, ast.Assign):
                assigns.extend((scope, t, n.value, scope) for t in n.targets)
            elif isinstance(n, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
                if n.value is not None:
                    assigns.append((scope, n.target, n.value, scope))
            elif isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)):
                assigns.append((scope, n.target, n.iter, scope))
            elif isinstance(n, ast.withitem):
                if n.optional_vars is not None:
                    assigns.append((scope, n.optional_vars, n.context_expr, scope))
            elif isinstance(n, (ast.Return, ast.Yield, ast.YieldFrom)):
                d = scope
                while d is not None and d.kind == "comp":
                    d = d.parent
                if n.value is not None and d is not None and d.kind == "def":
                    returns.append((d, n.value, scope))
            elif isinstance(n, ast.Call):
                calls.append((scope, n))
                self.call_scope[id(n)] = scope
            elif isinstance(n, ast.ExceptHandler):
                if n.name:
                    scope.names.add(n.name)
            stack.extend((c, scope) for c in ast.iter_child_nodes(n))

    def _first(self, assigns, calls) -> None:
        """What does not change while values are followed: which names hold an instance of a
        class of the module, an HTTP client or a ``uname()`` result, and where the user or host
        name is read."""
        mixed: set[tuple[_Scope, str]] = set()
        for scope, target, value, value_scope in assigns:
            self.budget.take(1)
            if isinstance(target, ast.Name):
                key = self.key(scope, target.id)
                made = None
                if isinstance(value, ast.Call) and isinstance(value.func, ast.Name):
                    made = self.defs.get(self.key(value_scope, value.func.id))
                if made is None or made.kind != "class" or self.instance.get(key, made) is not made:
                    mixed.add(key)
                else:
                    self.instance[key] = made
        for key in mixed:
            self.instance.pop(key, None)
        for scope, target, value, _value_scope in assigns:
            if not isinstance(value, ast.Call) or isinstance(target, str):
                continue
            self.budget.take(1)
            name = self.py.canon(value.func)
            if name in _UNAME_CALLS and isinstance(target, ast.Name):
                self.unames.add(self.key(scope, target.id))
            elif name in _CLIENT_CALLS:
                base, path, root = self.ref(target, scope)
                if base is not None and not isinstance(root, ast.Call):
                    self.clients.add((base, path))
        for _scope, call in calls:
            self.budget.take(1)
            name = self.py.canon(call.func)
            if name in _IDENTITY_CALLS or name in _UNAME_CALLS:
                self.reads.add(id(call))
                if self.first_read is None and name in _IDENTITY_CALLS:
                    self.first_read = call

    # -- names -----------------------------------------------------------------------------
    def key(self, scope: _Scope, name: str) -> tuple[_Scope, str]:
        """The variable ``name`` means in ``scope``: the scope that binds it, and the name."""
        got = self._keys.get((scope, name))
        if got is None:
            s: _Scope | None = scope
            first = True
            while s is not None and not ((first or s.kind != "class") and name in s.names
                                         and name not in s.outer):
                self.budget.take(1)
                s, first = s.parent, False
            got = self._keys[(scope, name)] = (s or self.module, name)
        return got

    def base(self, scope: _Scope, name: str) -> object:
        """What marks on ``name`` are kept under: the class when the name holds an instance of
        a class of the module (``self`` in a method, ``x = Cls()``), else the variable."""
        key = self.key(scope, name)
        owner = key[0]
        if owner.owner is not None and owner.this == name:
            return owner.owner
        return self.instance.get(key, key)

    def ref(self, node: ast.AST, scope: _Scope) -> tuple[object, tuple, ast.AST]:
        """``node`` as a place: what it starts from (None when that is not a name or a call of a
        function or class of the module), up to two constant fields, and the node it starts at.
        An index that is not a constant ends the fields: the container stands for them."""
        path: list[object] = []
        while True:
            if isinstance(node, ast.Attribute):
                path.append(node.attr)
            elif isinstance(node, ast.Subscript):
                index = node.slice.value if isinstance(node.slice, ast.Constant) else None
                path.append(index if isinstance(index, (str, int)) else None)
            else:
                break
            node = node.value
        self.budget.take(1 + len(path))
        path.reverse()
        if None in path:
            del path[path.index(None):]
        fields = tuple(path[:2])
        if isinstance(node, ast.Name):
            return self.base(scope, node.id), fields, node
        if isinstance(node, ast.Call):
            found = self.callee(node.func, scope)
            if found is not None:
                return (found if found.kind == "class" else ("ret", found)), fields, node
        return None, fields, node

    def callee(self, func: ast.AST, scope: _Scope) -> _Scope | None:
        """The function or class of the module that calling ``func`` in ``scope`` runs."""
        self.budget.take(1)
        if isinstance(func, ast.Name):
            return self.defs.get(self.key(scope, func.id))
        if not isinstance(func, ast.Attribute):
            return None
        owner = func.value
        cls = None
        if isinstance(owner, ast.Name):
            base = self.base(scope, owner.id)
            cls = base if isinstance(base, _Scope) else self.defs.get(base)  # type: ignore[arg-type]
        elif isinstance(owner, ast.Call) and isinstance(owner.func, ast.Name):
            cls = self.defs.get(self.key(scope, owner.func.id))
        if cls is None or cls.kind != "class":
            return None
        for c in cls.line:
            method = self.defs.get((c, func.attr))
            if method is not None and method.kind == "def":
                return method
        return None

    # -- marks -----------------------------------------------------------------------------
    def mark(self, base: object, path: tuple, level: int) -> None:
        if level <= 0 or self._mark.get((base, path), 0) >= level:
            return
        self._mark[(base, path)] = level
        for i in range(len(path)):
            if self._under.get((base, path[:i]), 0) < level:
                self._under[(base, path[:i])] = level
        self._kids.setdefault(base, set()).add(path)
        self._changed = True

    def _bases(self, base: object) -> list:
        return base.line if isinstance(base, _Scope) else [base]

    def exact(self, base: object, path: tuple) -> int:
        """The mark on the place itself or on what holds it."""
        return max(self._mark.get((b, path[:i]), 0)
                   for b in self._bases(base) for i in range(len(path) + 1))

    def lookup(self, base: object, path: tuple) -> int:
        """The mark a read of the place gives: its own, its holder's, or that of a field in it."""
        return max(self.exact(base, path), *(self._under.get((b, path), 0) for b in self._bases(base)))  # noqa: E501

    def _uname(self, node: ast.AST, scope: _Scope) -> bool:
        if isinstance(node, ast.Call):
            return self.py.canon(node.func) in _UNAME_CALLS
        return isinstance(node, ast.Name) and self.key(scope, node.id) in self.unames

    def _uname_field(self, node: ast.AST, scope: _Scope) -> int | None:
        """For a field of ``uname()``: 2 when it is the host name, 0 for another; else None."""
        if isinstance(node, (ast.Attribute, ast.Subscript)) and self._uname(node.value, scope):
            if isinstance(node, ast.Attribute):
                return 2 if node.attr in _UNAME_HOST else 0
            return 2 if isinstance(node.slice, ast.Constant) and node.slice.value == 1 else 0
        return None

    def level(self, node: ast.AST, scope: _Scope) -> int:
        """Whether the value of ``node`` carries the user or host name: 0, 1 or 2."""
        best = 0
        seen = 0
        stack: list[tuple[ast.AST, _Scope]] = [(node, scope)]
        self.budget.take(1)
        while stack and best < 2:
            if seen % 64 == 63:
                self.budget.take(64)
            seen += 1
            n, s = stack.pop()
            if isinstance(n, (ast.Constant, ast.Compare, ast.Lambda)):
                continue
            if isinstance(n, _COMPS):
                inner = self.inner.get(id(n), s)
                stack.extend((c, inner) for c in ast.iter_child_nodes(n))
            elif isinstance(n, ast.IfExp):
                stack += [(n.body, s), (n.orelse, s)]
            elif isinstance(n, (ast.Name, ast.Attribute, ast.Subscript)):
                field = self._uname_field(n, s)
                if field is not None:
                    best = max(best, field)
                    continue
                base, path, root = self.ref(n, s)
                if base is None:
                    if root is not n:
                        stack.append((root, s))
                    continue
                got = self.lookup(base, path)
                if isinstance(root, ast.Call) and got == 1:
                    stack.extend((a, s) for a in _arguments(root))
                else:
                    best = max(best, got)
            elif isinstance(n, ast.Call):
                best = max(best, self._call_level(n, s, stack))
            else:
                stack.extend((c, s) for c in ast.iter_child_nodes(n))
        return best

    def _call_level(self, n: ast.Call, s: _Scope, stack: list) -> int:
        if self._uname(n, s):
            return 0
        if self.py.canon(n.func) in _IDENTITY_CALLS:
            return 2
        found = self.callee(n.func, s)
        if found is not None:
            got = self.lookup(found if found.kind == "class" else ("ret", found), ())
            if got == 1:
                # It returns what it is given: this call returns what this call gives it.
                stack.extend((a, s) for a in _arguments(n))
            return 2 if got == 2 else 0
        f = n.func
        if isinstance(f, ast.Name):
            if f.id in _OPAQUE:
                return 0
        elif isinstance(f, ast.Attribute):
            if f.attr in _PREDICATES:
                return 0
            if f.attr == "get" and n.args and _const_str(n.args[0]) is not None:
                base, path, root = self.ref(f.value, s)
                if base is not None and not isinstance(root, ast.Call):
                    return self.lookup(base, _sub(path, n.args[0].value))  # type: ignore[attr-defined]
            stack.append((f.value, s))
        else:
            stack.append((f, s))
        stack.extend((a, s) for a in _arguments(n))
        return 0

    # -- following values ------------------------------------------------------------------
    def assign(self, base: object, path: tuple, value: ast.AST, scope: _Scope, cap: int = 2) -> None:  # noqa: E501
        """``value``, read in ``scope``, is stored at the place: mark what it carries."""
        self.budget.take(1)
        if len(path) < 2:
            pairs = None
            if isinstance(value, ast.Dict):
                pairs = list(zip(value.keys, value.values, strict=False))
            elif (isinstance(value, ast.Call) and isinstance(value.func, ast.Name)
                  and value.func.id == "dict" and not value.args):
                pairs = [(ast.Constant(kw.arg) if kw.arg else None, kw.value) for kw in value.keywords]  # noqa: E501
            if pairs is not None:
                for k, v in pairs:
                    self.budget.take(1)
                    name = k.value if isinstance(k, ast.Constant) else None
                    if isinstance(name, (str, int)):
                        self.assign(base, (*path, name), v, scope, cap)
                    else:
                        self.mark(base, path, min(cap, self.level(v, scope)))
                return
        level = None
        if (isinstance(value, (ast.Name, ast.Attribute, ast.Subscript, ast.Call))
                and self._uname_field(value, scope) is None):
            src, src_path, root = self.ref(value, scope)
            if src is not None:
                called = isinstance(root, ast.Call)
                cut = len(src_path)
                for b in self._bases(src):
                    kids = self._kids.get(b, ())
                    self.budget.take(len(kids))
                    for q in list(kids):
                        got = self._mark[(b, q)]
                        if len(q) > cut and q[:cut] == src_path and not (called and got < 2):
                            self.mark(base, (*path, *q[cut:])[:2], min(cap, got))
                level = self.exact(src, src_path)
                if called and level == 1:
                    level = max((self.level(a, scope) for a in _arguments(root)), default=0)
        if level is None:
            level = self.level(value, scope)
        self.mark(base, path, min(cap, level))

    def _store(self, scope: _Scope, target: object, value: ast.AST, value_scope: _Scope) -> None:
        if isinstance(target, str):
            # A parameter's default value.
            self.assign((scope, target), (), value, value_scope)
            return
        if isinstance(target, ast.Starred):
            target = target.value
        if isinstance(target, (ast.Tuple, ast.List)):
            elts = target.elts[:16]
            if isinstance(value, (ast.Tuple, ast.List)) and len(value.elts) == len(target.elts):
                for t, v in zip(elts, value.elts, strict=False):
                    self._store(scope, t, v, value_scope)
                return
            level = self.level(value, value_scope)
            for t in elts if level else ():
                if isinstance(t, ast.Starred):
                    t = t.value
                if isinstance(t, (ast.Name, ast.Attribute, ast.Subscript)):
                    base, path, root = self.ref(t, scope)
                    if base is not None and not isinstance(root, ast.Call):
                        self.mark(base, path, level)
            return
        if isinstance(target, (ast.Name, ast.Attribute, ast.Subscript)):
            base, path, root = self.ref(target, scope)
            if base is not None and not isinstance(root, ast.Call):
                self.assign(base, path, value, value_scope)

    def _call(self, scope: _Scope, call: ast.Call) -> None:
        """Arguments go to the parameters of the function that is called; a call such as
        ``items.append(x)`` puts ``x`` into ``items``."""
        self.budget.take(1)
        f = call.func
        found = self.callee(f, scope)
        if found is not None:
            self._bind(found, call.args, call.keywords, scope, isinstance(f, ast.Attribute))
            return
        if isinstance(f, ast.Attribute) and f.attr in _MUTATORS:
            base, path, root = self.ref(f.value, scope)
            if base is None or isinstance(root, ast.Call):
                return
            if f.attr == "update":
                for a in call.args[:1]:
                    self.assign(base, path, a, scope)
                for kw in call.keywords:
                    self.assign(base, _sub(path, kw.arg) if kw.arg else path, kw.value, scope)
            elif f.attr == "setdefault" and len(call.args) == 2 and _const_str(call.args[0]) is not None:  # noqa: E501
                self.assign(base, _sub(path, call.args[0].value), call.args[1], scope)  # type: ignore[attr-defined]
            else:
                for a in call.args:
                    self.mark(base, path, self.level(a, scope))
            return
        name = self.py.canon(f)
        target: ast.AST | None = None
        args: list[ast.AST] = []
        keywords: list[ast.keyword] = []
        if name in _STARTERS:
            given = {kw.arg: kw.value for kw in call.keywords if kw.arg}
            target = given.get("target") or given.get("function") or (call.args[1] if len(call.args) > 1 else None)  # noqa: E501
            if isinstance(given.get("args"), (ast.Tuple, ast.List)):
                args = given["args"].elts  # type: ignore[attr-defined]
            if isinstance(given.get("kwargs"), ast.Dict):
                keywords = [ast.keyword(arg=k.value, value=v)
                            for k, v in zip(given["kwargs"].keys, given["kwargs"].values, strict=False)  # type: ignore[attr-defined]  # noqa: E501
                            if _const_str(k) is not None]  # type: ignore[arg-type,union-attr]
        elif name == "atexit.register" and call.args:
            target, args, keywords = call.args[0], call.args[1:], call.keywords
        found = self.callee(target, scope) if target is not None else None
        if found is not None:
            self._bind(found, args, keywords, scope, isinstance(target, ast.Attribute))

    def _bind(self, found: _Scope, args: list, keywords: list, scope: _Scope, on_object: bool) -> None:  # noqa: E501
        d: _Scope | None = found
        if found.kind == "class":
            d = next((self.defs[(c, "__init__")] for c in found.line if (c, "__init__") in self.defs), None)  # noqa: E501
            on_object = True
        if d is None or d.kind != "def":
            return
        params = d.params[1:] if on_object and d.owner is not None else d.params
        self.budget.take(len(args) + len(keywords))
        for p, a in zip(params, args, strict=False):
            if not isinstance(a, ast.Starred):
                self.assign((d, p), (), a, scope, 1)
        for kw in keywords:
            if kw.arg and kw.arg in d.names:
                self.assign((d, kw.arg), (), kw.value, scope, 1)

    # -- what the rule asks ----------------------------------------------------------------
    def sends(self, call: ast.Call) -> bool:
        """``call`` makes a request, or opens the client that makes it."""
        self.budget.take(1)
        name = self.py.canon(call.func)
        if name in _SEND_CALLS or name in _CLIENT_CALLS:
            return True
        func = call.func
        if not (isinstance(func, ast.Attribute) and func.attr in _CLIENT_METHODS):
            return False
        owner = func.value
        if isinstance(owner, ast.Call):
            return self.py.canon(owner.func) in _CLIENT_CALLS
        base, path, root = self.ref(owner, self.call_scope.get(id(call), self.module))
        return base is not None and not isinstance(root, ast.Call) and (base, path) in self.clients

    def carries(self, call: ast.Call) -> bool:
        """``call`` makes a request and one of its arguments carries the user or host name."""
        got = self._carries.get(id(call))
        if got is None:
            scope = self.call_scope.get(id(call), self.module)
            got = self._carries[id(call)] = self.sends(call) and any(
                self.level(a, scope) for a in _arguments(call))
        return got


def _arguments(call: ast.Call) -> list[ast.AST]:
    return [*call.args, *(kw.value for kw in call.keywords)]


def _sub(path: tuple, field: object) -> tuple:
    return (*path, field) if len(path) < 2 else path


class _Work:
    """What one scan shares between its start files: each module is parsed once and what is
    asked of a module is answered once."""

    def __init__(self, by_path: dict[str, IndexedFile], budget: _Budget) -> None:
        self.by_path = by_path
        self.budget = budget
        self.parsed: dict[str, _Py] = {}
        self._places: dict[tuple[str, str], Place | None] = {}
        self._hints: dict[tuple[str, str], bool] = {}

    def mod(self, rel: str) -> _Py | None:
        f = self.by_path.get(rel)
        if f is None:
            return None
        self.budget.grow(rel, len(f.text))
        py = self.parsed.get(rel)
        if py is None:
            py = self.parsed[rel] = _Py(rel, f.text, self.budget)
        return py

    def hint(self, kind: str, rel: str) -> bool:
        """A cheap look at the text: can this module hold the part at all."""
        key = (kind, rel)
        if key not in self._hints:
            text = self.by_path[rel].text
            self.budget.take(1 + len(text) // 16)
            if kind == "devtcp":
                self._hints[key] = _DEVTCP in text
            else:
                pattern = _IDENTITY_HINT if kind == "identity" else _EXEC_HINT
                self._hints[key] = pattern.search(text) is not None
        return self._hints[key]

    def beacon_place(self, rel: str) -> Place | None:
        """Where the module reads the user or host name, when it also makes a request."""
        key = ("beacon", rel)
        if key not in self._places:
            place: Place | None = None
            py = self.parsed.get(rel)
            if py is not None and self.hint("identity", rel):
                flow = py.flow()
                read = flow.first_read
                if read is not None and any(flow.sends(c) for c in py.calls()):
                    place = (rel, read.lineno)
                else:
                    self.budget.take(1 + len(self.by_path[rel].text) // 4)
                    text_hit = read_again(self.by_path[rel], _text_beacon)
                    if text_hit:
                        place = (rel, text_hit[0].line_start)
            self._places[key] = place
        return self._places[key]

    def exec_place(self, rel: str) -> Place | None:
        """Where the module passes decoded text to exec or eval, in any of its code."""
        key = ("exec", rel)
        if key not in self._places:
            place = None
            py = self.parsed.get(rel)
            if py is not None and self.hint("exec", rel):
                sure, maybe = _decode_exec(py, py.calls())
                if sure or maybe:
                    place = (rel, [*sure, *maybe][0].lineno)  # type: ignore[attr-defined]
            self._places[key] = place
        return self._places[key]

    def devtcp_place(self, rel: str) -> Place | None:
        key = ("devtcp", rel)
        if key not in self._places:
            h = self.by_path[rel]
            self.budget.take(1 + len(h.text) // 16)
            self._places[key] = (rel, h.line_of_offset(h.text.find(_DEVTCP)))
        return self._places[key]


class _PyRun:
    """What a start file runs in the package's own modules: the body of each module it imports,
    and each of their functions it calls or hands to a thread, a timer or atexit. Followed by
    name; nothing is imported."""

    def __init__(self, work: _Work, roots: list[str]) -> None:
        self.work = work
        self.budget = work.budget
        self.by_path = work.by_path
        self.roots = list(dict.fromkeys(roots))
        self.mods: dict[str, _Py] = {}
        self.ran: dict[str, list[tuple[list[ast.AST], list[ast.AST]]]] = {}
        self.seen: set[tuple[str, int]] = set()

    def mod(self, rel: str) -> _Py | None:
        py = self.mods.get(rel)
        if py is None:
            py = self.work.mod(rel)
            if py is not None:
                self.mods[rel] = py
        return py

    def key(self, rel: str) -> tuple[int, ...]:
        """Which bodies of the module ran: what an answer about them is kept under."""
        ran = self.ran.get(rel, ())
        self.budget.take(1 + len(ran))
        return tuple(sorted(id(body) for body in ran))

    def calls(self, rel: str) -> list[ast.Call]:
        ran = self.ran.get(rel, ())
        self.budget.take(1 + sum(len(steps) for steps, _ in ran))
        return [n for steps, _ in ran for n in steps if isinstance(n, ast.Call)]

    def consts(self, rel: str) -> list[ast.AST]:
        ran = self.ran.get(rel, ())
        self.budget.take(1 + sum(len(consts) for _, consts in ran))
        return [n for _, consts in ran for n in consts]

    def find(self, dotted: str, py: _Py, level: int = 0) -> list[str]:
        """The files that importing ``dotted`` from ``py`` runs, the module itself last."""
        if level:
            base = posixpath.dirname(py.rel)
            for _ in range(min(level, _MAX_PARTS) - 1):
                base = posixpath.dirname(base)
            roots = [base]
        else:
            roots = self.roots
        parts = [p for p in dotted.split(".", _MAX_PARTS + 1) if p]
        if len(parts) > _MAX_PARTS:
            return []
        self.budget.take(1 + len(roots) * (1 + len(parts)))
        for root in roots:
            files: list[str] = []
            path = root
            if not parts and level:
                init = _join(path, "__init__.py")
                return [init] if init in self.by_path else []
            for i, part in enumerate(parts):
                path = _join(path, part)
                if f"{path}/__init__.py" in self.by_path:
                    files.append(f"{path}/__init__.py")
                elif i == len(parts) - 1 and f"{path}.py" in self.by_path:
                    files.append(f"{path}.py")
                elif i == len(parts) - 1:
                    files = []
            if files and files[-1].startswith(path):
                return files
        return []

    def _bodies(self, rels: list[str]) -> list[Def]:
        out: list[Def] = []
        for rel in rels:
            py = self.mod(rel)
            if py is not None and py.tree is not None:
                out.append((py, py.tree))
        return out

    def follow(self, py: _Py, node: ast.AST) -> None:
        """Run the body of ``node``, a module or a function of ``py``, and what it runs."""
        todo: list[Def] = [(py, node)]
        while todo:
            self.budget.take(1)
            py, node = todo.pop()
            key = (py.rel, id(node))
            if key in self.seen:
                continue
            self.seen.add(key)
            body = py.body(node)
            steps = body[0]
            self.budget.take(len(steps))
            self.ran.setdefault(py.rel, []).append(body)
            for n in steps:
                if isinstance(n, ast.Import):
                    self.budget.take(len(n.names))
                    for a in n.names:
                        todo += self._bodies(self.find(a.name, py))
                elif isinstance(n, ast.ImportFrom):
                    self.budget.take(len(n.names))
                    todo += self._bodies(self.find(n.module or "", py, n.level))
                    for a in n.names:
                        sub = f"{n.module}.{a.name}" if n.module else a.name
                        todo += self._bodies(self.find(sub, py, n.level))
                elif isinstance(n, ast.Call):
                    module = py.imported_by_call(n)
                    if module:
                        todo += self._bodies(self.find(module, py))
                    todo += self.targets(py, n.func)
                    for ref in self.started(py, n):
                        todo += self.targets(py, ref)

    def started(self, py: _Py, call: ast.Call) -> list[ast.AST]:
        """The functions ``call`` is given to run later: a thread's target, an atexit hook."""
        name = py.canon(call.func)
        if name in _STARTERS:
            self.budget.take(1 + len(call.keywords))
            refs = [kw.value for kw in call.keywords if kw.arg in ("target", "function")]
            return refs or call.args[1:2]
        return call.args[:1] if name == "atexit.register" else []

    def find_def(self, py: _Py, name: str, hops: int = 3) -> Def | None:
        """The function or class of the package that ``name`` means in ``py``."""
        self.budget.take(1)
        if name in py.funcs:
            return py, py.funcs[name]
        if name in py.classes:
            return py, py.classes[name]
        if name in py.bound and hops:
            module, level, attr = py.bound[name]
            files = self.find(module, py, level)
            owner = self.mod(files[-1]) if files else None
            if owner is not None and attr and owner is not py:
                return self.find_def(owner, attr, hops - 1)
        return None

    def named(self, py: _Py, expr: ast.AST) -> Def | None:
        """The function or class that the name or dotted name ``expr`` reads."""
        if isinstance(expr, ast.Name):
            return self.find_def(py, expr.id)
        dotted = _dotted(expr)
        if not dotted:
            return None
        head, *rest = dotted.split(".")
        if head in py.module_vars:
            module, level = py.module_vars[head], 0
        elif head in py.bound:
            module, level, attr = py.bound[head]
            if attr:
                module = f"{module}.{attr}" if module else attr
        else:
            return None
        while len(rest) > 1 and self.find(f"{module}.{rest[0]}", py, level):
            module = f"{module}.{rest.pop(0)}"
        files = self.find(module, py, level)
        owner = self.mod(files[-1]) if files else None
        return self.find_def(owner, rest[0], 2) if owner and len(rest) == 1 else None

    def targets(self, py: _Py, func: ast.AST, depth: int = 0) -> list[Def]:
        """The functions of the package that calling ``func`` runs."""
        self.budget.take(1)
        if isinstance(func, ast.Call):
            # getattr(obj, "name") with a constant name reads obj.name.
            if _dotted(func.func) == "getattr" and len(func.args) >= 2 and depth < 2:
                name = _fold(func.args[1], self.budget)
                if name and name.isidentifier():
                    read = ast.Attribute(value=func.args[0], attr=name, ctx=ast.Load())
                    return self.targets(py, read, depth + 1)
            return []
        if isinstance(func, ast.Attribute):
            value = func.value
            if isinstance(value, ast.Call):
                module = py.imported_by_call(value)
                if module:
                    files = self.find(module, py)
                    owner = self.mod(files[-1]) if files else None
                    return _callable(self.find_def(owner, func.attr, 2) if owner else None)
                # Reporter().send(): a method of the class that is instantiated on the spot.
                return _method(self.named(py, value.func), func.attr)
            if isinstance(value, ast.Name) and value.id not in py.bound:
                if value.id in ("self", "cls"):
                    return [(py, m) for m in py.methods.get(func.attr, ())]
                made = py.made.get(value.id)
                if made is not None and value.id not in py.module_vars:
                    return _method(self.named(py, made), func.attr)
        return _callable(self.named(py, func))


def _callable(found: Def | None) -> list[Def]:
    """What calling ``found`` runs: the function, or the constructor of the class."""
    if found is None:
        return []
    if isinstance(found[1], ast.ClassDef):
        return _method(found, "__init__")
    return [found]


def _method(found: Def | None, name: str) -> list[Def]:
    if found is None or not isinstance(found[1], ast.ClassDef):
        return []
    owner = found[0]
    return [(owner, m) for m in owner.methods.get(name, ())
            if owner.method_of.get(id(m)) is found[1]][:2]


def _is_command(cls: ast.ClassDef) -> bool:
    return any(_dotted(b).rsplit(".", 1)[-1] in _COMMAND_BASES for b in cls.bases[:8])


def _command_methods(run: _PyRun, py: _Py) -> list[Def]:
    """The methods of the install command classes setup.py defines or imports."""
    out: list[Def] = []
    found: list[Def] = [(py, cls) for cls in py.classes.values()]
    for name, (_module, _level, attr) in itertools.islice(py.bound.items(), 60):
        got = run.find_def(py, name) if attr else None
        if got is not None:
            found.append(got)
    run.budget.take(len(found))
    for owner, cls in found:
        if isinstance(cls, ast.ClassDef) and _is_command(cls):
            run.budget.take(len(cls.body))
            out += [(owner, n) for n in cls.body if isinstance(n, _DEFS)]
    return out


def _beacon_nodes(py: _Py, calls: list[ast.Call]) -> list[ast.AST]:
    """A request among ``calls`` whose arguments carry the user or host name, with a call among
    them that reads the name. Both have to be in code that ran."""
    flow = py.flow()
    read: ast.AST | None = None
    send: ast.AST | None = None
    for call in calls:
        py.budget.take(1)
        if id(call) in flow.reads and (read is None or (call is flow.first_read)):
            read = call
        if send is None and flow.carries(call):
            send = call
    if read is None or send is None:
        return []
    return [send] if read is send else [read, send]


def _devtcp_nodes(consts: list[ast.AST], budget: _Budget) -> list[ast.AST]:
    """The string among ``consts`` that opens ``/dev/tcp`` as a shell. Each string is read
    by itself: a shell named in one argument and a port check in the next are not one
    command line."""
    budget.take(1 + 2 * len(consts))
    consts = sorted(consts, key=lambda n: (n.lineno, n.col_offset))  # type: ignore[attr-defined]
    starts: list[int] = []
    size = 0
    for n in consts:
        starts.append(size)
        size += len(n.value) + 1  # type: ignore[attr-defined]
    budget.take(size // 8)
    text = "\n".join(n.value for n in consts)  # type: ignore[attr-defined]
    at = text.find(_DEVTCP)
    tries = 0
    while at >= 0 and tries < 40:
        tries += 1
        budget.take(50)
        if _SHELL_FORM.search(text, max(0, at - 160), at + 200):
            return [consts[bisect.bisect_right(starts, at) - 1]]
        at = text.find(_DEVTCP, at + 1)
    return []


def _lines(f: IndexedFile, nodes: list[ast.AST]) -> list[Evidence]:
    return [f.evidence_for_lines(n.lineno, getattr(n, "end_lineno", None) or n.lineno)  # type: ignore[attr-defined]  # noqa: E501
            for n in nodes]


def _text_beacon(h: IndexedFile) -> list[Evidence]:
    fp, send = _HOST_FINGERPRINT.search(h.text), _BEACON_SEND.search(h.text)
    if fp is None or send is None or h.in_comment(fp.start()):
        return []
    return [h.evidence_for_span(fp.start(), fp.end())]


def _setup_helpers(
    f: IndexedFile, work: _Work
) -> tuple[list[Evidence], list[Evidence], Place | None, Place | None]:
    """What setup.py runs in the package's own modules: beacon evidence, /dev/tcp shell evidence,
    and for each a place where the parts sit in a module that is imported but not shown to run."""
    budget = work.budget
    py = work.mod(f.relpath)
    if py is None or py.tree is None:
        return [], [], None, None
    base = posixpath.dirname(f.relpath)
    budget.take(1 + len(f.text) // 8)
    extra = [m.group(1) for m in itertools.islice(
        itertools.chain(_PATH_ROOT.finditer(f.text), _PACKAGE_DIR.finditer(f.text)), _MAX_ROOTS)]
    run = _PyRun(work, [_join(base, r) for r in ("", "src", "lib", *extra)])
    run.mods[py.rel] = py
    methods = _command_methods(run, py)
    if not methods:
        return [], [], None, None
    run.follow(py, py.tree)
    for owner, method in methods:
        run.follow(owner, method)
    beacon: list[Evidence] = []
    devtcp: list[Evidence] = []
    beacon_review: Place | None = None
    devtcp_review: Place | None = None
    budget.take(2 * len(run.mods))
    for rel in sorted(run.mods):
        h = work.by_path.get(rel)
        mod = run.mods[rel]
        if rel == f.relpath or h is None or mod.tree is None:
            continue
        key = run.key(rel)
        hit: list[ast.AST] = []
        if work.hint("identity", rel):
            if ("beacon", key) not in mod.memo:
                mod.memo[("beacon", key)] = _beacon_nodes(mod, run.calls(rel))
            hit = mod.memo[("beacon", key)]  # type: ignore[assignment]
        if hit:
            beacon += _lines(h, hit)
        elif beacon_review is None:
            beacon_review = work.beacon_place(rel)
        if work.hint("devtcp", rel):
            if ("devtcp", key) not in mod.memo:
                mod.memo[("devtcp", key)] = _devtcp_nodes(run.consts(rel), budget)
            shell: list[ast.AST] = mod.memo[("devtcp", key)]  # type: ignore[assignment]
            if shell:
                devtcp += _lines(h, shell)
            elif devtcp_review is None:
                devtcp_review = work.devtcp_place(rel)
    return beacon, devtcp, None if beacon else beacon_review, None if devtcp else devtcp_review


def _fold(node: ast.AST, budget: _Budget, depth: int = 0) -> str | None:
    """The string a constant expression builds, or None when it is not constant."""
    budget.take(1)
    text = _const_str(node)
    if text is not None:
        return text
    if depth > 24:
        return None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _fold(node.left, budget, depth + 1)
        right = _fold(node.right, budget, depth + 1) if left is not None else None
        if left is None or right is None or len(left) + len(right) > 200:
            return None
        return left + right
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "join"  # noqa: E501
            and len(node.args) == 1 and isinstance(node.args[0], (ast.List, ast.Tuple))):
        sep = _fold(node.func.value, budget, depth + 1)
        parts = [_fold(e, budget, depth + 1) for e in node.args[0].elts[:64]]
        if sep is not None and all(p is not None for p in parts):
            return sep.join(parts)[:200]  # type: ignore[arg-type]
    return None


def _getattr_runner(py: _Py, node: ast.AST) -> str:
    """``sure`` when ``node`` is ``getattr(builtins, "exec")`` (or a name that cannot be read off
    builtins), ``maybe`` when what it reads from is a name of unknown value, else ``""``."""
    if not (isinstance(node, ast.Call) and _dotted(node.func) == "getattr" and len(node.args) >= 2):
        return ""
    owner, attr = node.args[0], _fold(node.args[1], py.budget)
    if attr is not None and attr not in _EXEC_NAMES:
        return ""
    if isinstance(owner, ast.Call):
        return "sure" if py.imported_by_call(owner) == "builtins" else ""
    if py.canon(owner) in _BUILTINS:
        return "sure"
    return "maybe" if isinstance(owner, ast.Name) and owner.id not in py.aliases else ""


def _decode_exec(py: _Py, calls: list[ast.Call]) -> tuple[list[ast.AST], list[ast.AST]]:
    """Calls among ``calls`` that pass decoded text to exec or eval: the sure ones, and the ones
    made through a getattr on a name of unknown value."""
    if py.tree is None:
        return [], []
    runners, decoded = py.exec_names()
    sure: list[ast.AST] = []
    maybe: list[ast.AST] = []
    for n in calls:
        py.budget.take(1)
        func = n.func
        how = ""
        if isinstance(func, ast.Name):
            if func.id in _EXEC_NAMES and func.id not in py.funcs:
                how = "sure"
            else:
                how = runners.get(func.id, "")
                if not how and py.canon(func) in ("builtins.exec", "builtins.eval"):
                    how = "sure"
        elif isinstance(func, ast.Attribute):
            if func.attr in _EXEC_NAMES and py.canon(func.value) in _BUILTINS:
                how = "sure"
        else:
            how = _getattr_runner(py, func)
        if not how:
            continue
        carries = any(
            (isinstance(c, ast.Call) and _dotted(c.func).rsplit(".", 1)[-1] in _DECODERS)
            or (isinstance(c, ast.Name) and c.id in decoded)
            for a in n.args for c in _walk(py.budget, a)
        )
        if carries:
            (sure if how == "sure" else maybe).append(n)
    return sure, maybe


def _pth_import_decode(f: IndexedFile, work: _Work) -> tuple[list[Evidence], Place | None, bool]:
    """Evidence, the place for a note, and whether the reading stopped at its allowance."""
    budget = work.budget
    base = posixpath.dirname(f.relpath)
    roots = ["", base, "src", "lib", _join(base, "src")]
    out: list[Evidence] = []
    review: Place | None = None
    done: set[str] = set()
    spent = False
    try:
        budget.take(1 + len(f.text) // 4)
        for number, line in enumerate(f.text.splitlines(), 1):
            budget.take(1)
            # The same line a second time runs the same code: it is read once.
            if not line.startswith(("import ", "import\t")) or line in done:
                continue
            if len(done) >= _MAX_PTH_LINES:
                raise _Spent
            done.add(line)
            py = _Py(f.relpath, line, budget)
            if py.tree is None:
                continue
            run = _PyRun(work, roots)
            run.mods[py.rel] = py
            run.follow(py, py.tree)
            budget.take(2 * len(run.mods))
            for rel in sorted(run.mods):
                h = work.by_path.get(rel)
                mod = run.mods[rel]
                if rel == f.relpath or h is None or mod.tree is None or not work.hint("exec", rel):
                    continue
                key = ("exec", run.key(rel))
                if key not in mod.memo:
                    mod.memo[key] = _decode_exec(mod, run.calls(rel))
                sure, maybe = mod.memo[key]  # type: ignore[misc]
                if sure:
                    out += [f.evidence_for_lines(number, number), *_lines(h, sure[:2])]
                elif review is None:
                    review = (rel, maybe[0].lineno) if maybe else work.exec_place(rel)
    except (_Spent, RecursionError):
        spent = True
    return out[:_MAX_EVIDENCE], None if out else review, spent


# --- ruby: extconf.rb that writes a download and makes it start again ---------------------------
_RB_NET = re.compile(
    r"(?<![\w:])Net::HTTP(?!\w)|(?<![\w:])URI\.open(?!\w)|(?<![\w:])OpenURI(?!\w)"
    r"|(?<![\w:])URI\s{0,3}\([^()\n]{0,200}\)\s{0,3}\.\s{0,3}(?:open|read)(?!\w)"
    r"|(?<![\w:])TCPSocket\s{0,3}\.\s{0,3}(?:new|open)(?!\w)|(?<![\w.])open\s{0,3}\(\s{0,3}[\"']https?://"  # noqa: E501
)
# `curl -fsSL …` or `"curl", "-o", …`: the tool with an option or an address, not `curl/curl.h`.
_RB_SHELL_GET = re.compile(r"(?<![\w/.-])(?:curl|wget)(?:[\"']\s{0,3},\s{0,3}[\"'])?\s{0,3}(?:-{1,2}[A-Za-z]|https?://)")  # noqa: E501
_RB_SHELL_OUT = re.compile(r"(?<![\w/.-])(?:curl|wget)(?![\w/.])[^\n]{0,160}?\s(?:-o|-O|--output|>)[\"',\s]{1,6}([~/\w.-]{4,200})")  # noqa: E501
_RB_ASSIGN = re.compile(r"^[ \t]{0,40}(\w{1,60})\s{0,3}=(?!=)\s{0,3}(\S[^\n]{0,400})$", re.M)
_RB_BLOCK_VAR = re.compile(r"\|\s{0,3}(\w{1,60})\s{0,3}\|")
_RB_WRITE = re.compile(r"(?<![\w.])File\s{0,3}\.\s{0,3}(?:write|binwrite)\s{0,3}\(?\s{0,3}")
_RB_OPEN_WRITE = re.compile(r"(?<![\w.])File\s{0,3}\.\s{0,3}open\s{0,3}\(\s{0,3}")
_RB_COPY = re.compile(r"(?<![\w.])IO\s{0,3}\.\s{0,3}copy_stream\s{0,3}\(?\s{0,3}")
# A line that makes something start again: a unit's ExecStart, an @reboot entry, or the crontab
# command given a new table (`crontab -`, `| crontab`, `"crontab", "-"`). The word crontab in a
# message to the user is not one.
_RB_PERSIST_LINE = re.compile(
    r"ExecStart\s{0,3}=|@reboot(?!\w)|\|\s{0,3}crontab(?![\w.])"
    r"|(?<![\w.-])crontab[\"']?\s{0,3},?\s{0,3}[\"']?-(?![\w-])"
)
_RB_PERSIST = re.compile(
    r"systemctl\s{1,3}--user(?!\w)|\.config/systemd/user|[\"']systemd[\"']\s{0,3},\s{0,3}[\"']user[\"']"  # noqa: E501
    r"|ExecStart\s{0,3}=|(?<![\w.-])crontab(?![\w.])|@reboot(?!\w)"
)
_RB_REQUIRE = re.compile(r"""(?<![\w.])(require_relative|load|require)\s{0,3}\(?\s{0,3}["'](\.{0,2}/?[\w./-]{1,100})["']""")  # noqa: E501
# require File.expand_path('../lib/x', __dir__) and require File.join(__dir__, 'x')
_RB_REQUIRE_FROM = re.compile(
    r"""(?<![\w.])(?:require|load)\s{0,3}\(?\s{0,3}File\s{0,3}\.\s{0,3}(?:expand_path|join)\s{0,3}\(\s{0,3}"""
    r"""(?:["']([\w./-]{1,100})["']\s{0,3},\s{0,3}(__dir__|__FILE__|File\.dirname\s{0,3}\(?\s{0,3}__FILE__\s{0,3}\)?)"""
    r"""|(?:__dir__|File\.dirname\s{0,3}\(?\s{0,3}__FILE__\s{0,3}\)?)((?:\s{0,3},\s{0,3}["'][\w./-]{1,100}["']){1,6}))"""
)
_RB_QUOTED = re.compile(r"""["']([\w./-]{1,100})["']""")
_RB_STRING = re.compile(r"""^\s{0,3}(["'])([^"'\n]{4,200})\1""")
_RB_WORD = re.compile(r"^\s{0,3}([a-z_]\w{0,60})(?![\w.(])")
_RB_NAME = re.compile(r"(?<![\w.])[A-Za-z_]\w{0,60}")
_RB_TOKEN = re.compile(r"[\w/.~-]{1,200}")
_RB_COPY_OF = re.compile(r"[a-z_]\w{0,60}")
_NEWLINE = re.compile(r"\n")
_RB_MAX_FILES = 40
_RB_MAX_ODD = 8
# How far after a call its arguments are read. A call and what it writes sit closer than this.
_RB_NEAR = 300


def _rb_requires(g: IndexedFile, budget: _Budget) -> list[tuple[str, str]]:
    """What ``g`` loads: how (require, require_relative, load) and the path as written, made
    relative to the folder of ``g`` when the line builds it from ``__dir__`` or ``__FILE__``."""
    budget.take(1 + len(g.text) // 4)
    out = [(m.group(1), m.group(2))
           for m in itertools.islice(_RB_REQUIRE.finditer(g.text), _MAX_REQUIRES)]
    for m in itertools.islice(_RB_REQUIRE_FROM.finditer(g.text), _MAX_REQUIRES):
        if m.group(1):
            # expand_path(x, __FILE__) starts from the file itself, one level deeper.
            spec = m.group(1) if m.group(2) == "__dir__" or "dirname" in m.group(2) else f"x/{m.group(1)}"  # noqa: E501
        else:
            spec = "/".join(_RB_QUOTED.findall(m.group(3)))
        out.append(("require_relative", spec))
    budget.take(len(out))
    return out[:_MAX_REQUIRES]


def _rb_names(text: str, start: int = 0, end: int | None = None) -> list[str]:
    """The names in a piece of Ruby text, each read once: what the lookups below cost."""
    return _RB_NAME.findall(text, start, len(text) if end is None else end)


class _Lines:
    """Where the lines of a text start, worked out once."""

    def __init__(self, text: str, budget: _Budget) -> None:
        budget.take(1 + len(text) // 8)
        self.size = len(text)
        self.starts = [0, *(m.end() for m in _NEWLINE.finditer(text))]
        budget.take(len(self.starts))

    def of(self, at: int) -> tuple[int, int]:
        i = bisect.bisect_right(self.starts, at) - 1
        end = self.starts[i + 1] - 1 if i + 1 < len(self.starts) else self.size
        return self.starts[i], end


def _rb_dropped(g: IndexedFile, lines: _Lines, budget: _Budget) -> list[tuple[int, str]]:
    """Where ``g`` writes what it downloaded, and the path: a literal, or the name that holds it."""
    text = g.text
    budget.take(1 + len(text) // 2)
    out: list[tuple[int, str]] = []
    for m in _RB_SHELL_OUT.finditer(text):
        budget.take(1)
        if not g.in_comment(m.start()):
            out.append((m.start(), m.group(1)))
    if _RB_NET.search(text) is None:
        return out
    # name -> where its values are, and whether it holds a download (worked out when asked).
    values: dict[str, list[tuple[int, int]]] = {}
    for m in _RB_ASSIGN.finditer(text):
        budget.take(1)
        values.setdefault(m.group(1), []).append(m.span(2))
    net_vars: dict[str, bool] = {}
    if "|" in text:
        for m in _RB_NET.finditer(text):
            end = min(lines.of(m.start())[1], m.end() + _RB_NEAR)
            budget.take(1 + (end - m.end()) // 8)
            for name in _RB_BLOCK_VAR.findall(text, m.end(), end):
                net_vars[name] = True

    def from_net(start: int, end: int, depth: int = 3) -> bool:
        budget.take(1 + max(0, end - start) // 4)
        if _RB_NET.search(text, start, end):
            return True
        for name in _rb_names(text, start, end) if depth else ():
            budget.take(1)
            if name not in net_vars:
                net_vars[name] = False  # a name that is built from itself ends here
                net_vars[name] = any(from_net(s, e, depth - 1) for s, e in values.get(name, ())[:4])
            if net_vars[name]:
                return True
        return False

    def target(at: int) -> str | None:
        budget.take(8)
        rest = text[at:at + 220]
        m = _RB_STRING.match(rest)
        if m:
            return m.group(2)
        m = _RB_WORD.match(rest)
        return m.group(1) if m else None

    for m in _RB_WRITE.finditer(text):
        end = min(lines.of(m.start())[1], m.end() + _RB_NEAR)
        path = target(m.end())
        if path and from_net(min(end, m.end() + len(path)), end) and not g.in_comment(m.start()):
            out.append((m.start(), path))
    for m in _RB_OPEN_WRITE.finditer(text):
        path = target(m.end())
        if path and from_net(m.end() + len(path), min(len(text), m.end() + _RB_NEAR + 100)) and not g.in_comment(m.start()):  # noqa: E501
            out.append((m.start(), path))
    for m in _RB_COPY.finditer(text):
        # IO.copy_stream(source, destination)
        end = min(lines.of(m.start())[1], m.end() + _RB_NEAR)
        budget.take(1 + (end - m.end()) // 8)
        comma = text.rfind(",", m.end(), end)
        path = target(comma + 1) if comma > 0 else None
        if path and from_net(m.end(), comma) and not g.in_comment(m.start()):
            out.append((m.start(), path))
    return out


class _Rb:
    """One Ruby file of a gem's build: what it downloads to where, and what its lines that make
    something start again name. Read once, however many build scripts load the file."""

    def __init__(self, g: IndexedFile, budget: _Budget) -> None:
        self.f = g
        self.budget = budget
        text = g.text
        lines = _Lines(text, budget)
        self.drops = _rb_dropped(g, lines, budget)
        self._copies: dict[str, list[str]] | None = None
        self.lines: list[tuple[int, int]] = []
        self.named: dict[str, tuple[int, int]] = {}
        budget.take(1 + len(text) // 2)
        for m in _RB_PERSIST_LINE.finditer(text):
            budget.take(1)
            s, e = lines.of(m.start())
            if (self.lines and self.lines[-1] == (s, e)) or g.in_comment(m.start()):
                continue
            self.lines.append((s, e))
            tokens = _RB_TOKEN.findall(text, s, e)
            budget.take(len(tokens) + (e - s) // 8)
            for token in tokens:
                self.named.setdefault(token, (s, e))
        self.download: Place | None = None
        for m in itertools.chain(_RB_NET.finditer(text), _RB_SHELL_GET.finditer(text)):
            budget.take(1)
            if not g.in_comment(m.start()):
                self.download = (g.relpath, g.line_of_offset(m.start()))
                break
        self.persist = False
        for m in _RB_PERSIST.finditer(text):
            budget.take(1)
            if not g.in_comment(m.start()):
                self.persist = True
                break
        self._hit: tuple[int, tuple[int, int]] | None | bool = False

    @property
    def copies(self) -> dict[str, list[str]]:
        """name -> the names it is copied to (`bin = dst`)."""
        if self._copies is None:
            self._copies = {}
            self.budget.take(1 + len(self.f.text) // 8)
            for m in _RB_ASSIGN.finditer(self.f.text):
                self.budget.take(1)
                value = m.group(2).strip()
                if _RB_COPY_OF.fullmatch(value) and value != m.group(1):
                    self._copies.setdefault(value, []).append(m.group(1))
        return self._copies

    def hit(self) -> tuple[int, tuple[int, int]] | None:
        """The write of a download whose path a start-again line of this file names."""
        if self._hit is False:
            self._hit = self._find()
        return self._hit  # type: ignore[return-value]

    def _find(self) -> tuple[int, tuple[int, int]] | None:
        if not self.lines or not self.drops:
            return None
        odd = 0
        for at, path in self.drops:
            self.budget.take(8)
            names = [path]
            for name in names:
                if len(names) < 6:
                    names += [c for c in self.copies.get(name, ())[:6] if c not in names]
            for name in names:
                if name in self.named:
                    return at, self.named[name]
            if not _RB_TOKEN.fullmatch(path) and odd < _RB_MAX_ODD:
                # A path with a space or an interpolation in it is not one token: look for it
                # as text, for the first few such paths only.
                odd += 1
                for s, e in self.lines[:_MAX_CALLS]:
                    self.budget.take(1 + (e - s) // 8)
                    if self.f.text.find(path, s, e) >= 0:
                        return at, (s, e)
        return None


class _RbWork:
    """What one scan shares between the build scripts of a gem."""

    def __init__(self, by_path: dict[str, IndexedFile], budget: _Budget) -> None:
        self.by_path = by_path
        self.budget = budget
        self.files: dict[str, _Rb] = {}
        self.requires: dict[str, list[tuple[str, str]]] = {}
        self._lib: dict[str, list[str]] | None = None

    def lib(self) -> dict[str, list[str]]:
        """A bare name is looked up on the load path: the gem's own lib folders."""
        if self._lib is None:
            self._lib = {}
            self.budget.take(1 + 2 * len(self.by_path))
            for p in self.by_path:
                at = p.rfind("lib/")
                if at >= 0 and (at == 0 or p[at - 1] == "/") and p.endswith(".rb"):
                    self._lib.setdefault(p[at + 4:-3], []).append(p)
        return self._lib

    def closure(self, f: IndexedFile) -> tuple[list[IndexedFile], bool]:
        """The files ``f`` loads, itself first, and whether the limit cut the list short."""
        seen = [f]
        have = {f.relpath}
        cut = False
        for g in seen:
            self.budget.grow(g.relpath, len(g.text))
            if g.relpath not in self.requires:
                self.requires[g.relpath] = _rb_requires(g, self.budget)
            for how, spec in self.requires[g.relpath]:
                self.budget.take(4)
                here = posixpath.normpath(posixpath.join(posixpath.dirname(g.relpath), spec))
                cands = [here, f"{here}.rb"]
                if how == "require" and not spec.startswith("."):
                    cands += self.lib().get(spec, [])[:2]
                for cand in cands:
                    if cand in self.by_path and cand not in have:
                        if len(seen) >= _RB_MAX_FILES:
                            cut = True
                            continue
                        have.add(cand)
                        seen.append(self.by_path[cand])
        return seen, cut


def _gem_persist(f: IndexedFile, work: _RbWork) -> tuple[list[Evidence], Place | None, bool]:
    """Evidence, the place for a note, and whether more files are loaded than were read."""
    files, cut = work.closure(f)
    download: Place | None = None
    persist = False
    for g in files:
        work.budget.take(1)
        rb = work.files.get(g.relpath)
        if rb is None:
            rb = work.files[g.relpath] = _Rb(g, work.budget)
        hit = rb.hit()
        if hit is not None:
            at, (s, e) = hit
            return [g.evidence_for_span(at, at + 10), g.evidence_for_span(s, e)], None, False
        download = download or rb.download
        persist = persist or rb.persist
    return [], download if persist else None, cut


# --- C#: download an .exe to Temp from a raw-content host and start it ---------------------------
_CS_FOLD = re.compile(r'"\s{0,3}\+\s{0,3}"')
_CS_DOWNLOAD_FILE = re.compile(r"(?<!\w)DownloadFile(?:Async|TaskAsync)?\s{0,3}\(")
_CS_WRITE_BYTES = re.compile(r"(?<!\w)File\s{0,3}\.\s{0,3}WriteAllBytes(?:Async)?\s{0,3}\(")
_CS_CREATE = re.compile(r"(?<!\w)File\s{0,3}\.\s{0,3}(?:Create|OpenWrite)\s{0,3}\(|(?<!\w)new\s{1,3}FileStream\s{0,3}\(")  # noqa: E501
_CS_BYTES = re.compile(r"(?<!\w)(?:GetByteArrayAsync|DownloadData(?:Async|TaskAsync)?|ReadAsByteArrayAsync)\s{0,3}\(")  # noqa: E501
_CS_STREAM = re.compile(r"(?<!\w)(?:GetStreamAsync|GetResponseStream|OpenRead|ReadAsStreamAsync)\s{0,3}\(")  # noqa: E501
_CS_TEMP = re.compile(
    r"(?<!\w)GetTempPath\s{0,3}\(|%TEMP%|%TMP%|(?<!\w)GetTempFileName\s{0,3}\("
    r"|(?<!\w)GetEnvironmentVariable\s{0,3}\(\s{0,3}\"(?:TEMP|TMP)\"", re.I,
)
_CS_RAW_HOST = re.compile(r"raw\.githubusercontent\.com|gist\.githubusercontent\.com|pastebin\.com/raw|cdn\.discordapp\.com/attachments", re.I)  # noqa: E501
_CS_DECRYPT = re.compile(r"(?<!\w)CreateDecryptor\s{0,3}\(|(?<!\w)TransformFinalBlock\s{0,3}\(")
_CS_EXE = re.compile(r'"([\w .-]{1,60}\.exe)"', re.I)
_CS_EXE_NAME = re.compile(r'(?<!\w)(\w{1,60})\s{0,3}=\s{0,3}"([\w .-]{1,60}\.exe)"', re.I)
_CS_START = re.compile(r"(?<!\w)Process\s{0,3}\.\s{0,3}Start\s{0,3}\(|(?<!\w)new\s{1,3}ProcessStartInfo\s{0,3}\(")  # noqa: E501
_CS_WORD = re.compile(r"[A-Za-z_]\w{0,60}")
_CS_STRING = re.compile(r'"(?:[^"\\\n]|\\.){0,400}"')
_CS_FILE_NAME = re.compile(r"(?<!\w)FileName\s{0,3}=(?!=)\s{0,3}([^,;{}]{1,200})[,;}]")
_CS_ARGUMENTS = re.compile(r"(?<!\w)Arguments\s{0,3}=(?!=)\s{0,3}([^,;{}]{1,200})[,;}]")
_CS_SHELL = re.compile(r'@?"(?:cmd(?:\.exe)?|%COMSPEC%)"', re.I)
# `"/c start " + dst` and `$"/c start {dst}"`: the program the command shell is told to start.
_CS_SHELL_START = re.compile(
    r'@?"\s{0,3}/c\s{1,3}(?:start\s{1,3})?(?:[^"\\]|\\.){0,40}"\s{0,3}\+\s{0,3}([^+]{1,200})'
    r'|\$"\s{0,3}/c\s{1,3}(?:start\s{1,3})?[^"{]{0,40}\{\s{0,3}(\w{1,60})\s{0,3}\}[^"{]{0,10}"',
    re.I,
)
_CS_SOURCES = 12
_CS_METHOD = re.compile(r"(?<![\w.])([A-Za-z_]\w{0,60})\s{0,3}\(([^(){};]{0,300})\)\s{0,40}(?:\{|=>)")  # noqa: E501
_CS_NOT_METHODS = frozenset({"if", "for", "foreach", "while", "switch", "catch", "using", "lock", "fixed"})  # noqa: E501
# `name = value;`: the name, and its value read without moving on, so a declaration inside the
# value of another one is seen too.
_CS_DECLARED = re.compile(r"(?<![\w.])([A-Za-z_]\w{0,60})\s{0,3}=(?!=)(?=\s{0,3}([^;]{1,400});)")
_CS_PER_FILE = 20
_CS_MAX_GIVEN = 400


def _cs_args(text: str, opened: int, budget: _Budget, limit: int = 600) -> list[str]:
    """The arguments of the call whose ``(`` is at ``opened``, split at its own commas. Reads at
    most ``limit`` characters; an argument list longer than that gives nothing."""
    out: list[str] = []
    depth, last, i = 0, opened + 1, opened + 1
    end = min(len(text), opened + limit)
    try:
        while i < end:
            ch = text[i]
            if ch == '"':
                verbatim = text[i - 1] == "@" or text[max(0, i - 2):i] == "@$"
                i += 1
                while i < end and text[i] != '"':
                    i += 2 if text[i] == "\\" and not verbatim else 1
            elif ch in _OPEN:
                depth += 1
            elif ch in _SHUT:
                if depth == 0:
                    out.append(text[last:i].strip())
                    return out
                depth -= 1
            elif ch == "," and depth == 0:
                out.append(text[last:i].strip())
                last = i + 1
            i += 1
        return []
    finally:
        budget.take(1 + (i - opened) // 2)


def _cs_commented(text: str, at: int) -> bool:
    # `//` before ``at`` on its line, outside a string literal.
    low = max(0, at - 400)
    head = text[max(text.rfind("\n", low, at) + 1, low):at]
    return "//" in head and "//" in _CS_STRING.sub('""', head)


def _cs_shell_start(command: str) -> str:
    m = _CS_SHELL_START.fullmatch(command.strip())
    return (m.group(1) or m.group(2)).strip() if m else ""


class _Cs:
    """One C# file: where it writes a download, and where it starts a program."""

    def __init__(self, f: IndexedFile, budget: _Budget) -> None:
        self.f = f
        self.budget = budget
        self.text = text = f.text
        budget.take(1 + 2 * len(text))
        folded = _CS_FOLD.sub("", text)
        # The address is not in the file as text: it is decrypted when the code runs.
        hidden = (_CS_DECRYPT.search(text) is not None and "Aes" in text
                  and '"http' not in folded.lower())
        self.dropper = hidden or bool(_CS_RAW_HOST.search(folded))
        self._declared: dict[str, str] | None = None
        self._values: dict[str, str] = {}
        self._looked = 0
        self.drops: list[tuple[int, str]] = []
        # The downloads whose own address is the raw-content one (or the decrypted one).
        self.marked: set[int] = set()
        self.starts: list[tuple[int, str]] = []
        for at, args in self._calls(_CS_DOWNLOAD_FILE):
            if len(args) >= 2:
                self.drops.append((at, args[1]))
                if hidden or self.reaches(args[0]):
                    self.marked.add(at)
        for at, args in self._calls(_CS_WRITE_BYTES):
            if len(args) >= 2 and _CS_BYTES.search(self.value(args[1])):
                self.drops.append((at, args[0]))
                if hidden or self.reaches(args[1]):
                    self.marked.add(at)
        if _CS_STREAM.search(text) and "CopyTo" in text:
            from_raw = hidden or any(self.reaches(self._statement(m.start()))
                                     for m in itertools.islice(_CS_STREAM.finditer(text), 4))
            for at, args in self._calls(_CS_CREATE):
                if args and args[0]:
                    self.drops.append((at, args[0]))
                    if from_raw:
                        self.marked.add(at)
        for at, args in self._calls(_CS_START):
            if len(args) >= 2 and _CS_SHELL.fullmatch(args[0]):
                started = _cs_shell_start(args[1])
                if started:
                    self.starts.append((at, started))
            elif args and args[0]:
                self.starts.append((at, args[0]))
        # `new ProcessStartInfo { FileName = dst }` and `psi.FileName = dst`.
        for m in itertools.islice(_CS_FILE_NAME.finditer(text), _CS_PER_FILE):
            budget.take(8)
            if _cs_commented(text, m.start()):
                continue
            started = m.group(1).strip()
            if _CS_SHELL.fullmatch(started):
                command = _CS_ARGUMENTS.search(text, max(0, m.start() - 300), m.end() + 300)
                started = _cs_shell_start(command.group(1)) if command else ""
            if started:
                self.starts.append((m.start(), started))

    def _statement(self, at: int) -> str:
        low = max(0, at - 300)
        start = max(self.text.rfind(";", low, at), self.text.rfind("{", low, at), low - 1) + 1
        end = self.text.find(";", at, at + 400)
        return self.text[start:end if end >= 0 else at + 400].strip()

    def reaches(self, expr: str, depth: int = 4, seen: set[str] | None = None) -> bool:
        """Whether ``expr`` is built from a raw-content address: in its own text, or in the value
        of a name it uses, a few declarations deep."""
        value = self.value(expr)
        self.budget.take(1 + len(value) // 4)
        if _CS_RAW_HOST.search(value):
            return True
        seen = set() if seen is None else seen
        if depth == 0:
            return False
        for name in dict.fromkeys(_CS_WORD.findall(_CS_STRING.sub('""', value))):
            self.budget.take(1)
            if name in seen or self._looked >= _CS_SOURCES * _CS_PER_FILE:
                continue
            seen.add(name)
            self._looked += 1
            if self.value(name) != name and self.reaches(name, depth - 1, seen):
                return True
        return False

    def _calls(self, pattern: re.Pattern[str]) -> list[tuple[int, list[str]]]:
        out: list[tuple[int, list[str]]] = []
        for m in pattern.finditer(self.text):
            self.budget.take(8)
            if len(out) >= _CS_PER_FILE:
                break
            if not _cs_commented(self.text, m.start()):
                out.append((m.start(), _cs_args(self.text, m.end() - 1, self.budget)))
        return out

    def value(self, expr: str) -> str:
        """``expr``, or the value its name is first declared with, with ``"a" + "b"`` joined."""
        if expr not in self._values:
            self.budget.take(1 + len(expr) // 8)
            value = expr
            if _CS_WORD.fullmatch(expr):
                if self._declared is None:
                    # Every declaration of the file, read in one pass.
                    self._declared = {}
                    self.budget.take(1 + len(self.text) // 2)
                    for m in _CS_DECLARED.finditer(self.text):
                        self.budget.take(2)
                        self._declared.setdefault(m.group(1), m.group(2))
                value = self._declared.get(expr, expr)
            self._values[expr] = _CS_FOLD.sub("", value)
        return self._values[expr]

    def param(self, at: int, value: str) -> tuple[str, int] | None:
        """When the path in ``value`` ends in a parameter of the method that holds ``at``: that
        method and the position of the parameter."""
        name, params = "", []
        self.budget.take(400)
        for m in _CS_METHOD.finditer(self.text, max(0, at - 3000), at):
            if m.group(1) not in _CS_NOT_METHODS:
                name = m.group(1)
                params = [p.split("=")[0].split()[-1] for p in m.group(2).split(",") if p.split()]
        for i, p in enumerate(params[:16]):
            self.budget.take(1 + len(value) // 8)
            if name and re.search(rf"(?<![\w.\"]){re.escape(p)}(?![\w\"(])", value):
                return name, i
        return None


def _cs_drop(files: list[IndexedFile], budget: _Budget) -> tuple[list[Evidence], Place | None]:
    if not files:
        return [], None
    budget.start(files[0].relpath, len(files[0].text))
    parsed: list[_Cs] = []
    for f in files:
        budget.grow(f.relpath, len(f.text))
        budget.take(1 + len(f.text) // 2)
        if (_CS_DOWNLOAD_FILE.search(f.text) or _CS_START.search(f.text)
                or _CS_BYTES.search(f.text) or _CS_STREAM.search(f.text)):
            parsed.append(_Cs(f, budget))
    droppers = [cs for cs in parsed if cs.dropper and cs.drops]
    unmarked: list[tuple[_Cs, int]] = []
    starts = [(cs, at, arg, cs.value(arg)) for cs in parsed for at, arg in cs.starts]
    if not droppers or not starts:
        return [], None

    def found(cs: _Cs, at: int, other: _Cs, start_at: int) -> tuple[list[Evidence], None] | None:
        if at not in cs.marked:
            # The file names a raw-content address, but this download does not use it.
            unmarked.append((cs, at))
            return None
        return [cs.f.evidence_for_span(at, at + 12),
                other.f.evidence_for_span(start_at, start_at + 13)], None

    # A started Temp path by the .exe name in it, and the ones that end in a parameter.
    by_exe: dict[str, tuple[_Cs, int]] = {}
    by_param: list[tuple[_Cs, int, tuple[str, int]]] = []
    for other, start_at, _arg, started in starts:
        budget.take(1 + len(started) // 4)
        if not _CS_TEMP.search(started):
            continue
        names = [m.group(1).lower() for m in _CS_EXE.finditer(started)]
        for name in names:
            by_exe.setdefault(name, (other, start_at))
        if not names and len(by_param) < 8:
            param = other.param(start_at, started)
            if param:
                by_param.append((other, start_at, param))
    passed: list[tuple[_Cs, int, tuple[str, int]]] = []
    for cs in droppers:
        for at, dst in cs.drops:
            value = cs.value(dst)
            budget.take(1 + len(value) // 4 + len(cs.starts))
            if not _CS_TEMP.search(value):
                continue
            exe = _CS_EXE.search(value)
            if exe is None:
                param = cs.param(at, value) if len(passed) < 8 else None
                if param:
                    passed.append((cs, at, param))
                continue
            if _CS_WORD.fullmatch(dst):
                hit = next((found(cs, at, cs, s) for s, arg in cs.starts if arg == dst), None)
                if hit:
                    return hit
            if exe.group(1).lower() in by_exe:
                hit = found(cs, at, *by_exe[exe.group(1).lower()])
                if hit:
                    return hit
    if passed and by_param:
        # Both paths are Temp plus a parameter: one caller must give both methods the same
        # argument, and that argument must name an .exe.
        exe_names: set[str] = set()
        # What each of those methods is given, read in one pass over the files.
        given: dict[tuple[str, int], set[str]] = {
            key: set() for key in [*(p[2] for p in passed), *(p[2] for p in by_param)]}
        wanted: dict[str, list[int]] = {}
        for name, position in given:
            wanted.setdefault(name, []).append(position)
        names = "|".join(re.escape(n) for n in sorted(wanted))
        pattern = re.compile(r"(?<!\w)(" + names + r")\s{0,3}\(")
        for f in files:
            budget.take(1 + len(f.text) // 2)
            exe_names.update(m.group(1) for m in _CS_EXE_NAME.finditer(f.text))
            for m in itertools.islice(pattern.finditer(f.text), _CS_MAX_GIVEN):
                args = _cs_args(f.text, m.end() - 1, budget)
                for position in wanted[m.group(1)]:
                    if position < len(args) and args[position]:
                        given[(m.group(1), position)].add(args[position])
        for cs, at, drop in passed:
            for other, start_at, start in by_param:
                both = given[drop] & given[start]
                budget.take(1 + len(both))
                for arg in both:
                    if _CS_EXE.fullmatch(arg) or arg.rsplit(".", 1)[-1] in exe_names:
                        hit = found(cs, at, other, start_at)
                        if hit:
                            return hit
    cs, at = unmarked[0] if unmarked else (droppers[0], droppers[0].drops[0][0])
    return [], (cs.f.relpath, cs.f.line_of_offset(at))


def _rule(rid: str, title: str, description: str, recommendation: str, cap: Capability, **kw) -> RuleSpec:  # noqa: E501
    return RuleSpec(
        id=rid, category="supply_chain", severity=Severity.HIGH, title=title,
        description=description, recommendation=recommendation, capability=cap,
        threat_class=ThreatClass.MALICIOUS_INDICATOR, **kw,
    )


# What the note says when the parts of a rule are present and the link between them is not shown.
_REVIEW = {
    R_SETUP_BEACON: (
        "setup.py imports a local module that reads the user or host name and makes a request",
        "setup.py overrides an install command and imports this module, which reads the user or "
        "host name and makes a request. The name was not seen to go into a request in code that "
        "setup.py runs, so this is not a finding. Read what the module's requests send.",
    ),
    R_SETUP_DEVTCP: (
        "setup.py imports a local module that opens /dev/tcp",
        "setup.py overrides an install command and imports this module, which opens a bash "
        "/dev/tcp path. It was not seen to give a shell its input from that socket in code that "
        "setup.py runs, so this is not a finding. A port check looks the same.",
    ),
    R_PTH_IMPORT: (
        "A .pth line imports a module that can run decoded text",
        "The module a .pth line imports decodes text and runs it, in a function the line was not "
        "seen to call or through a getattr on a name whose value is not known. Read the module.",
    ),
    R_GEM_PERSIST: (
        "Gem build script downloads a file, and it or a file it loads sets up cron or systemd",
        "extconf.rb or a file it loads downloads over the network, and one of them names cron or "
        "a systemd user unit. The downloaded file was not seen in the unit or the cron entry, so "
        "this is not a finding. Read what the entry starts.",
    ),
    R_CS_DROP: (
        "C# code downloads from a raw-content host and the package starts a program",
        "Code of this package downloads from a raw-content host (or from an address it decrypts), "
        "and code of the package starts a program. The started program was not seen to be the "
        "downloaded file, so this is not a finding. Read what is started.",
    ),
}


# The note when a gem's build script loads more files than are read.
_UNREAD = (
    "A gem build script loads more files than were read",
    "extconf.rb in this package loads so many files of the package that the reading stopped at "
    "its limit. What the rest of them do at install was not read, so this is not a finding and "
    "not a clean result. Read the files the build script loads.",
)
# The note when a start file, or what it runs, uses up the work allowed for its size.
_LARGE = (
    "A start file was too large to finish reading",
    "setup.py, a .pth file, a gem's extconf.rb or C# code in this package, with the files it "
    "runs, took more work to read than is allowed for its size, so the reading stopped. What "
    "the rest does was not read: this is not a finding and not a clean result. Read the file "
    "and the files it loads.",
)


class Research20261225bScanner(Scanner):
    name = "research_20261225b"
    rules = [
        _rule(
            R_SETUP_BEACON, "setup.py runs code of a local module that reads the user or host name and makes a request",  # noqa: E501
            "setup.py overrides an install-time command class and runs code of a module of the "
            "same package: the module's body when it is imported, or a function that setup.py "
            "calls. That code reads the user name or host name and makes an HTTP request. The "
            "reporting sits one file away from the install hook.",
            "Do not install this package. Read the module and what its request sends.",
            Capability.INSTALL_TIME_EXECUTION, names=("setup.py",),
        ),
        _rule(
            R_SETUP_DEVTCP, "setup.py runs code of a local module that opens a /dev/tcp shell",
            "setup.py overrides an install-time command class and runs code of a module of the "
            "same package that gives a shell a bash /dev/tcp socket as its input or output, the "
            "form of a reverse shell.",
            "Do not install this package. Treat the installing machine as compromised.",
            Capability.INSTALL_TIME_EXECUTION, names=("setup.py",),
        ),
        _rule(
            R_PTH_IMPORT, "A .pth line runs a module that decodes a blob and executes it",
            "A .pth file runs at every Python start. Its import line runs code of a module of "
            "this package (the module's body, or a function the line calls) that decodes text "
            "(base64, zlib, hex) and passes it to exec or eval, directly or through getattr on "
            "builtins.",
            "Do not install this package. Remove the .pth file and read the module it imports.",
            Capability.DYNAMIC_CODE_EXECUTION, suffixes=(".pth",),
        ),
        _rule(
            R_GEM_PERSIST, "Gem build script downloads a file and starts it from a systemd unit or cron entry",  # noqa: E501
            "extconf.rb, or a file it loads, writes a download to a path and names that path in a "
            "systemd unit or a cron entry. A build script that prepares a native extension has no "
            "reason to leave a downloaded program that starts again later.",
            "Do not install this gem. Check ~/.config/systemd/user and the crontab if it was.",
            Capability.INSTALL_TIME_EXECUTION, suffixes=(".rb",),
        ),
        _rule(
            R_CS_DROP, "C# code downloads an executable to Temp from a raw-content host and starts it",  # noqa: E501
            "Code in this package downloads a file from a raw-content host (or from an address it "
            "decrypts at run time) into the Temp folder under an .exe name, and code of the "
            "package starts that file. The program is whatever the address serves.",
            "Do not use this package. Check the address and the files in Temp.",
            Capability.SHELL_EXECUTION, suffixes=(".cs",),
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        ev: dict[str, list[Evidence]] = {r.id: [] for r in self.rules}
        review: dict[str, Place] = {}

        def note(rule: str, place: Place | None) -> None:
            if place is not None:
                review.setdefault(rule, place)

        by_path = {f.relpath: f for f in index.files}
        budget = _Budget()
        work = _Work(by_path, budget)
        gems = _RbWork(by_path, budget)
        # The start files whose reading stopped at its allowance, with the rules they were read for.
        large: list[tuple[IndexedFile, tuple[str, ...]]] = []
        unread: IndexedFile | None = None
        cs_files: list[IndexedFile] = []
        for f in index.files:
            if is_test_path(f.relpath):
                continue
            rules: tuple[str, ...] = ()
            try:
                if f.suffix == ".py" and f.name.lower() == "setup.py":
                    rules = (R_SETUP_BEACON, R_SETUP_DEVTCP)
                    budget.start(f.relpath, len(f.text))
                    budget.take(1 + len(f.text) // 8)
                    if _CMDCLASS.search(f.text):
                        beacon, devtcp, beacon_place, devtcp_place = _setup_helpers(f, work)
                        ev[R_SETUP_BEACON] += beacon
                        ev[R_SETUP_DEVTCP] += devtcp
                        note(R_SETUP_BEACON, beacon_place)
                        note(R_SETUP_DEVTCP, devtcp_place)
                elif f.suffix == ".pth":
                    rules = (R_PTH_IMPORT,)
                    budget.start(f.relpath, len(f.text))
                    found, place, spent = _pth_import_decode(f, work)
                    ev[R_PTH_IMPORT] += found
                    note(R_PTH_IMPORT, place)
                    if spent:
                        large.append((f, rules))
                elif f.suffix == ".rb" and f.name in ("extconf.rb", "mkrf_conf.rb"):
                    rules = (R_GEM_PERSIST,)
                    budget.start(f.relpath, len(f.text))
                    found, place, cut = _gem_persist(f, gems)
                    ev[R_GEM_PERSIST] += found
                    note(R_GEM_PERSIST, place)
                    if cut and not found:
                        unread = unread or f
                elif f.suffix == ".cs":
                    cs_files.append(f)
            except (_Spent, RecursionError):
                large.append((f, rules))
        try:
            found, place = _cs_drop(cs_files, budget)
            ev[R_CS_DROP] += found
            note(R_CS_DROP, place)
        except (_Spent, RecursionError):
            large.append((cs_files[0], (R_CS_DROP,)))
        notes = [
            NeedsReview(category="supply_chain", title=_REVIEW[rule][0], reason=_REVIEW[rule][1],
                        file=rel, line=line)
            for rule, (rel, line) in review.items() if not ev[rule]
        ]
        if unread is not None:
            notes.append(NeedsReview(category="supply_chain", title=_UNREAD[0], reason=_UNREAD[1],
                                     file=unread.relpath, line=1))
        stopped = next((f for f, rules in large if not all(ev[r] for r in rules)), None)
        if stopped is not None:
            notes.append(NeedsReview(category="supply_chain", title=_LARGE[0], reason=_LARGE[1],
                                     file=stopped.relpath, line=1))
        return ScanResult(
            findings=[_finding_from_rule(r, ev[r.id][:_MAX_EVIDENCE]) for r in self.rules if ev[r.id]],  # noqa: E501
            needs_review=notes,
        )
