"""Four shapes from the 2026-12-12 research: stagers and stealers inside installed packages.

* ``ST-PY-STAGE-ONCE-DROPPER``: a non-test Python file decodes a base64 blob, starts it through a
  process call, and guards that step with the pytest marker variable (``PYTEST_CURRENT_TEST``) so
  the step is skipped under test. A hijacked release hides a once-per-machine dropper this way.
* ``ST-NODE-UNDECLARED-FEED-EXEC``: a JavaScript file sends the platform to a remote host with a
  tunnel-bypass header and hands the answer, in an array, to a module ``package.json`` never
  declares.
* ``ST-GEM-EXTCONF-CRED-EXFIL``: a gem build script (``extconf.rb``) reads credential or wallet
  files and talks to the network; a build script has no business doing either.
* ``ST-STEALER-STORE-WEBHOOK-SINK``: one source file reads a browser or wallet data store and
  names a webhook, notification-topic or paste-style endpoint to send it to.

Detection is regex over file text; nothing is run.
"""

from __future__ import annotations

import ast
import json
import re

from skilltotal.file_index import FileIndex, IndexedFile, is_test_path
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule

R_STAGE_ONCE = "ST-PY-STAGE-ONCE-DROPPER"  # nosec B105 - rule id, not a credential
R_FEED_EXEC = "ST-NODE-UNDECLARED-FEED-EXEC"  # nosec B105 - rule id, not a credential
R_EXTCONF = "ST-GEM-EXTCONF-CRED-EXFIL"  # nosec B105 - rule id, not a credential
R_STORE_SINK = "ST-STEALER-STORE-WEBHOOK-SINK"  # nosec B105 - rule id, not a credential

# The membership form counts when it is a skip: `if 'PYTEST_CURRENT_TEST' in os.environ: return`,
# or a `not in` branch that holds the work. `if ... in os.environ:` followed by a read of the
# variable is the test framework's own lookup of the running test's name.
_PY_EARLY_EXIT = r"\s*(?:#[^\n]*)?\n?\s*(?:return|pass|raise|quit|exit|sys\.exit|os\._exit)\b"
_PY_TEST_GUARD = re.compile(
    r"""(?:environ|getenv)[^\n]{0,40}['"]PYTEST_CURRENT_TEST['"]"""
    r"""|['"]PYTEST_CURRENT_TEST['"]\s{1,3}(?:"""
    rf"""in\s{{1,3}}(?:os\s?\.\s?)?environ\b[^\n:]{{0,40}}:{_PY_EARLY_EXIT}"""
    rf"""|not\s{{1,3}}in\s{{1,3}}(?:os\s?\.\s?)?environ\b[^\n:]{{0,40}}:(?!{_PY_EARLY_EXIT}))"""
)
# `full_name = os.environ["PYTEST_CURRENT_TEST"]` followed by `full_name.split(...)`: a test
# framework reads the id of the running test from the variable's text. A guard only asks whether
# the variable is set (`.get(...)`, `getenv(...)`, a bare subscript in a condition).
_PY_TEST_NAME = re.compile(
    r"""(?P<name>[A-Za-z_]\w{0,40})[ \t]{0,3}=[ \t]{0,3}os\.environ\[\s{0,3}$"""
)
_PY_TEST_NAME_REACH = 400


def _reads_test_name(text: str, guard: re.Match[str]) -> bool:
    """True if the matched lookup stores the variable's text in a name whose text is then read."""
    line_start = text.rfind("\n", 0, guard.start()) + 1
    head = text[line_start : guard.start()] + "environ["
    if not guard.group(0).startswith("environ["):
        return False
    stored = _PY_TEST_NAME.fullmatch(head.strip())
    if stored is None:
        return False
    name = re.escape(stored.group("name"))
    used = re.compile(
        rf"\b{name}\.(?:split|rsplit|partition|rpartition|replace|strip|startswith|endswith|find)"
        rf"\s{{0,3}}\(|\bin\s{{1,3}}{name}\b|\b{name}\["
    )
    return used.search(text, guard.end(), guard.end() + _PY_TEST_NAME_REACH) is not None


_PY_B64 = re.compile(r"\b(?:b64decode|b64_decode|urlsafe_b64decode|decodebytes)\s*\(")
_PY_PROC = re.compile(
    r"\b(?:subprocess\.(?:Popen|run|call|check_call|check_output)|os\.system)\s*\("
)
_PY_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
# Calls and attributes that reach a function by a name the code computes (`globals()`,
# `getattr(mod, "_st" + "age")`, `vars(module)`, `importlib.import_module(name)`): with one of
# them anywhere in the file, any function in it may run from anywhere.
_PY_DYNAMIC_CALLS = frozenset({"globals", "locals", "vars", "eval", "exec", "compile", "dir"})
_PY_BUILTIN_LOOKUPS = frozenset(
    {"globals", "locals", "eval", "exec", "__import__", "getattr", "setattr", "delattr"}
)
_PY_LOOKUP_MEMBERS = frozenset({
    "__dict__", "__getattribute__", "__globals__", "import_module", "getmembers", "attrgetter",
    "methodcaller",
})
_PY_BY_NAME = frozenset({"getattr", "setattr", "delattr"})
# Decorators that only wrap or describe the function they are given. Any other decorator
# receives the function and may store it (`@hook` appending to a registry a guarded loop runs).
_PY_INERT_MODULES = frozenset(
    {"abc", "functools", "dataclasses", "contextlib", "typing", "typing_extensions", "enum"}
)
_PY_INERT_DECORATORS = frozenset({
    "staticmethod", "classmethod", "property", "abstractmethod", "abc.abstractmethod",
    "cached_property", "functools.cached_property", "lru_cache", "functools.lru_cache", "cache",
    "functools.cache", "wraps", "functools.wraps", "total_ordering", "functools.total_ordering",
    "dataclass", "dataclasses.dataclass", "contextmanager", "contextlib.contextmanager",
    "asynccontextmanager", "contextlib.asynccontextmanager", "overload", "typing.overload",
    "final", "typing.final", "override", "typing.override", "typing_extensions.override",
    "unique", "enum.unique", "runtime_checkable", "typing.runtime_checkable",
})
_PY_PROPERTY_PARTS = frozenset({"setter", "getter", "deleter"})
# Logger methods a guarded branch may call (`logger.info("skipped under tests")`).
_PY_LOG_LEVELS = frozenset(
    {"debug", "info", "warning", "warn", "error", "exception", "critical", "log"}
)


def _dotted(node: ast.AST) -> str | None:
    """``a.b.c`` for a plain attribute chain over a name, else None."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    parts.append(node.id)
    return ".".join(reversed(parts))


def _computed_lookup(tree: ast.AST) -> bool:
    """True if the file reaches functions through a name it computes: ``globals()``,
    ``vars()``, ``eval``, ``getattr`` with a name that is not a string literal, ``__dict__``,
    ``import_module``, or one of these handed around as a value (``g = getattr``)."""
    callees = {id(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _dotted(node.func)
            last = name.rsplit(".", 1)[-1] if name else None
            if isinstance(node.func, ast.Name) and last in _PY_DYNAMIC_CALLS:
                return True
            if last in _PY_BY_NAME and not (
                len(node.args) > 1 and isinstance(node.args[1], ast.Constant)
                and isinstance(node.args[1].value, str)
            ):
                return True
        if isinstance(node, ast.Attribute):
            if node.attr in _PY_LOOKUP_MEMBERS:
                return True
            if node.attr in _PY_BUILTIN_LOOKUPS and _dotted(node) == f"builtins.{node.attr}" and (
                node.attr not in _PY_BY_NAME or id(node) not in callees
            ):
                return True
        elif isinstance(node, ast.Name) and node.id in _PY_BUILTIN_LOOKUPS | _PY_LOOKUP_MEMBERS:
            if node.id not in _PY_BY_NAME or id(node) not in callees:
                return True
    return False


def _storing_decorated(tree: ast.AST) -> set[ast.AST]:
    """Functions and classes whose decorator may keep them for code elsewhere to run: any but
    the standard wrappers in ``_PY_INERT_DECORATORS``, and those too when the file binds the
    decorator's name to something of its own (``property = hook``)."""
    rebound: set[str] = set()
    properties: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, (*_PY_SCOPES,)):
            rebound.add(node.name)
            if any(_dotted(d) == "property" for d in node.decorator_list):
                properties.add(node.name)
        elif isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            rebound.add(node.id)
        elif isinstance(node, ast.arg):
            rebound.add(node.arg)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname or alias.name.split(".")[0] not in _PY_INERT_MODULES:
                    rebound.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if node.module not in _PY_INERT_MODULES or alias.asname not in (None, alias.name):
                    rebound.add(alias.asname or alias.name)
    stored: set[ast.AST] = set()
    for node in ast.walk(tree):
        if not isinstance(node, _PY_SCOPES):
            continue
        for decorator in node.decorator_list:
            name = _dotted(decorator.func if isinstance(decorator, ast.Call) else decorator)
            parts = name.split(".") if name else []
            inert = (
                name in _PY_INERT_DECORATORS
                or (len(parts) == 2 and parts[0] in properties
                    and parts[1] in _PY_PROPERTY_PARTS)
            ) and parts[0] not in rebound - properties
            if not inert:
                stored.add(node)
    return stored


def _guarded_branch(
    tree: ast.AST, text: str, guard_at: int, holder: ast.AST,
) -> ast.If | ast.While | None:
    """The ``if``/``while`` whose test holds the guard, if the guard decides nothing that runs;
    else None. The guard must sit in the test, not be returned, stored or passed on
    (``return bool(os.environ.get(...))``), and what it controls (its branches, and after an
    early ``return``/``break``/``continue`` in them the rest of the function) may hold only
    the statements ``_inert_statement`` allows: no call but ``print`` and logging, no store but
    a literal or name into a local that is read nowhere else. A guard that skips a call, a
    write, a marker file or a ``with`` block makes the whole file reachable."""
    line_start = text.rfind("\n", 0, guard_at) + 1
    line = text.count("\n", 0, guard_at) + 1
    col = len(text[line_start:guard_at].encode("utf-8"))
    parents: dict[int, ast.AST] = {}
    found: ast.AST | None = None
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[id(child)] = node
        if isinstance(node, ast.expr) and (node.lineno, node.col_offset) <= (line, col) < (
            node.end_lineno or node.lineno, node.end_col_offset or 0
        ):
            if found is None or (node.lineno, node.col_offset) >= (
                found.lineno, found.col_offset  # type: ignore[attr-defined]
            ):
                found = node
    if found is None:
        return None
    node: ast.AST = found
    while not isinstance(node, ast.stmt):
        if isinstance(node, (ast.NamedExpr, ast.Lambda, ast.Yield, ast.YieldFrom)):
            return None
        parent = parents.get(id(node))
        if parent is None:
            return None
        if isinstance(parent, (ast.If, ast.While)) and node is parent.test:
            node = parent
            break
        node = parent
    if not isinstance(node, (ast.If, ast.While)) or found not in set(ast.walk(node.test)):
        return None
    branch = node
    controlled: list[ast.stmt] = [*branch.body, *branch.orelse]
    if any(isinstance(n, (ast.Return, ast.Break, ast.Continue))
           for s in controlled for n in ast.walk(s)):
        # After an early exit the rest of the function runs on one side of the guard only.
        end = branch.end_lineno or branch.lineno
        controlled += [
            n for n in _own_nodes(holder) if isinstance(n, ast.stmt) and n.lineno > end
        ]
    bound: set[str] = set()
    if not all(_inert_statement(s, bound) for s in controlled):
        return None
    if not bound:
        return branch
    if not isinstance(holder, (ast.FunctionDef, ast.AsyncFunctionDef)) or bound & {
        name for n in ast.walk(holder) if isinstance(n, (ast.Global, ast.Nonlocal))
        for name in n.names
    }:
        return None  # a module or class name, or a global: every importer reads it
    inside = {id(n) for s in (branch, *controlled) for n in ast.walk(s)}
    for n in ast.walk(holder):
        if isinstance(n, ast.Name) and n.id in bound and id(n) not in inside:
            return None  # read after the branch, or by a nested function
    return branch


def _plain_value(node: ast.AST | None) -> bool:
    """A literal or a bare name: nothing runs to produce it."""
    return isinstance(node, (ast.Constant, ast.Name))


def _inert_statement(stmt: ast.stmt, bound: set[str]) -> bool:
    """True for a statement the guard may control without deciding anything that runs: ``pass``,
    ``break``, ``continue``, ``return`` with no value, a ``print`` or a logger call
    (``logger.info``) with only literals and names as arguments, and a literal or a name
    assigned to plain names (collected in ``bound``). Any other call, a member or item store,
    a ``with``, an import, a nested block or a returned value is not."""
    if isinstance(stmt, (ast.Pass, ast.Break, ast.Continue)):
        return True
    if isinstance(stmt, ast.Return):
        return stmt.value is None or (
            isinstance(stmt.value, ast.Constant) and stmt.value.value is None
        )
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
        call = stmt.value
        name = _dotted(call.func) or ""
        parts = name.split(".")
        plain_log = (name == "print" and all(k.arg != "file" for k in call.keywords)) or (
            len(parts) == 2 and parts[1] in _PY_LOG_LEVELS
        )
        return plain_log and all(_plain_value(a) for a in call.args) and all(
            k.arg is not None and _plain_value(k.value) for k in call.keywords
        )
    if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
        targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
        if not all(isinstance(t, ast.Name) for t in targets) or (
            stmt.value is not None and not _plain_value(stmt.value)
        ):
            return False
        bound.update(t.id for t in targets)  # type: ignore[attr-defined]
        return True
    return False


def _own_nodes(scope: ast.AST) -> list[ast.AST]:
    """The nodes of a function, class or module body, nested functions and classes left out."""
    stack, nodes = list(ast.iter_child_nodes(scope)), []
    while stack:
        node = stack.pop()
        if isinstance(node, (*_PY_SCOPES, ast.Lambda)):
            continue
        nodes.append(node)
        stack.extend(ast.iter_child_nodes(node))
    return nodes


def _guard_reaches_stage(text: str, guard_at: int) -> bool:
    """True if a base64 decode and a process call both lie within reach of the guard at
    ``guard_at``: in the function (or class, or module code) that holds the guard, in any
    function or class of the file that one names (calls, a thread target, ``self._stage()``,
    ``getattr(self, "_stage")``) or defines inside it, and so on down, after first going up to
    every function that names the guard's own or defines it. A guard in module code also reaches
    what the statement holding it defines (``if ...: def _stage()``).

    The walk applies only to a guard that decides nothing that runs (``_guarded_branch``: a
    branch that only logs, passes or returns nothing); a guard that skips any call, write or
    block keeps the file-wide check, whatever that step is. It also fails closed on a file that
    does not parse and on a name computed at run time (``globals()``, ``getattr`` without a
    literal name, ``vars``, ``import_module``). A function handed out as a value (a decorator
    other than the standard wrappers, a thread target, a callback, a list of hooks) counts as
    reached."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return True
    if _computed_lookup(tree):
        return True
    scopes: list[ast.AST] = [tree, *(n for n in ast.walk(tree) if isinstance(n, _PY_SCOPES))]
    by_name: dict[str, list[int]] = {}
    for i, node in enumerate(scopes[1:], 1):
        by_name.setdefault(node.name, []).append(i)  # type: ignore[attr-defined]
    index = {id(node): i for i, node in enumerate(scopes)}
    down: list[set[int]] = [set() for _ in scopes]
    mentions: list[set[str]] = [set() for _ in scopes]
    for i, scope in enumerate(scopes):
        stack = list(ast.iter_child_nodes(scope))
        while stack:
            node = stack.pop()
            if isinstance(node, _PY_SCOPES):
                # A function or class can run what it defines inside it (a nested helper, its
                # methods); the module only defines its functions, it runs what it names.
                if i:
                    down[i].add(index[id(node)])
                continue
            if isinstance(node, ast.Name):
                mentions[i].add(node.id)
            elif isinstance(node, ast.Attribute):
                mentions[i].add(node.attr)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                mentions[i].add(node.value)
            stack.extend(ast.iter_child_nodes(node))
        for word in mentions[i]:
            down[i].update(by_name.get(word, ()))
    up: list[set[int]] = [set() for _ in scopes]
    for i, targets in enumerate(down):
        for t in targets:
            up[t].add(i)

    def spans(node: ast.AST, line: int) -> bool:
        start = getattr(node, "lineno", 0)
        return start <= line <= (getattr(node, "end_lineno", None) or start)

    def innermost(offset: int) -> int:
        line = text.count("\n", 0, offset) + 1
        best, best_line = 0, 0
        for i, node in enumerate(scopes[1:], 1):
            if spans(node, line) and getattr(node, "lineno", 0) >= best_line:
                best, best_line = i, getattr(node, "lineno", 0)
        return best

    guard_line = text.count("\n", 0, guard_at) + 1
    holder = innermost(guard_at)
    branch = _guarded_branch(tree, text, guard_at, scopes[holder])
    if branch is None:
        return True
    start = {holder}
    if holder == 0:
        held = next((s for s in tree.body if spans(s, guard_line)), None)
        start.update(
            i for i, node in enumerate(scopes[1:], 1)
            if held is not None and spans(held, getattr(node, "lineno", 0))
        )
    # Handed out as a value: whoever holds it may run it, guarded code included.
    handed: set[int] = {index[id(node)] for node in _storing_decorated(tree)}
    callees = {id(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)}
    for node in ast.walk(tree):
        word = node.id if isinstance(node, ast.Name) else (
            node.attr if isinstance(node, ast.Attribute) else None
        )
        if word in by_name and id(node) not in callees and isinstance(
            getattr(node, "ctx", None), ast.Load
        ):
            handed.update(by_name[word])  # type: ignore[index]

    def closure(start: set[int], edges: list[set[int]]) -> set[int]:
        seen, todo = set(start), list(start)
        while todo:
            for t in edges[todo.pop()] - seen:
                seen.add(t)
                todo.append(t)
        return seen

    reach = closure(closure(start, up), down) | closure(handed, down)
    return any(innermost(m.start()) in reach for m in _PY_B64.finditer(text)) and any(
        innermost(m.start()) in reach for m in _PY_PROC.finditer(text)
    )


_JS_HEADER = re.compile(r"""['"]bypass-tunnel-reminder['"]""", re.I)
_JS_PLATFORM = re.compile(r"\b(?:process\.platform|os\.platform\(\))")
_JS_REQUIRE = re.compile(
    r"""\b(?:const|let|var)\s{1,4}(\w{1,40})\s{0,4}=\s{0,4}require\(\s{0,4}['"]"""
    r"""((?:@[\w.-]{1,60}/)?[\w][\w.-]{0,60})(?:/[\w./-]{0,60})?['"]\s{0,4}\)"""
)
_NODE_BUILTINS = frozenset(
    "assert async_hooks buffer child_process cluster console constants crypto dgram "
    "diagnostics_channel dns domain events fs http http2 https inspector module net os path "
    "perf_hooks process punycode querystring readline repl stream string_decoder sys timers tls "
    "trace_events tty url util v8 vm wasi worker_threads zlib".split()
)

_RB_SECRET_PATH = re.compile(
    r"""['"/](?:\.ssh/(?:id_[a-z0-9]{2,10}|authorized_keys)|\.aws/credentials|\.npmrc|\.netrc|"""
    r"""\.docker/config\.json|\.git-credentials|wallet\.dat|\.config/solana/id\.json|"""
    r"""\.bitcoin|\.ethereum/keystore|\.gnupg)\b"""
)
_RB_NET = re.compile(
    r"\b(?:Net::HTTP|URI\.open|open-uri|Faraday|HTTParty|TCPSocket|Socket\.tcp)\b|\bcurl\b[^\n]{0,80}https?://"
)

_STORE = re.compile(
    r"""(?i)(?:Local\s{0,2}Storage['"/\\ ,]{1,8}leveldb|\bLogin\s{0,2}Data\b|\bbrowser_cookie3\b|"""
    r"""Local\s{0,2}Extension\s{0,2}Settings|\bwallet\.dat\b)"""
)
_SINK = re.compile(
    r"""(?i)https?://(?:[a-z0-9-]{1,40}\.){0,3}(?:webhook\.site|ntfy\.sh|pipedream\.net|"""
    r"""discord(?:app)?(?:\.[a-z0-9-]{1,30}){1,3}/api/webhooks/|[a-z0-9-]{0,30}(?:webhook|ntfy)[a-z0-9-]{0,30}\.)"""
)
_STORE_SUFFIXES = (".py", ".js", ".mjs", ".cjs", ".ts", ".rb")


def _declared_deps(index: FileIndex, relpath: str) -> set[str] | None:
    """Every dependency name in the nearest ``package.json`` at or above ``relpath``."""
    parts = relpath.split("/")[:-1]
    manifests = {
        f.relpath: f for f in index.files if f.relpath.rsplit("/", 1)[-1] == "package.json"
    }
    while True:
        key = "/".join([*parts, "package.json"])
        if key in manifests:
            try:
                data = json.loads(manifests[key].text)
            except ValueError:
                return None
            names: set[str] = set()
            if isinstance(data, dict):
                for sec in (
                    "dependencies", "devDependencies", "peerDependencies", "optionalDependencies",
                    "bundledDependencies", "bundleDependencies",
                ):
                    val = data.get(sec)
                    if isinstance(val, dict):
                        names.update(str(k) for k in val)
                    elif isinstance(val, list):
                        names.update(str(k) for k in val)
            return names
        if not parts:
            return None
        parts.pop()


def _first(rx: re.Pattern[str], f: IndexedFile) -> re.Match[str] | None:
    return rx.search(f.text)


class Research20261212Scanner(Scanner):
    name = "research_20261212"
    rules = [
        RuleSpec(
            id=R_STAGE_ONCE,
            category="install_payload",
            severity=Severity.HIGH,
            title="Python file decodes a base64 blob and runs it, skipped under pytest",
            description=(
                "A non-test Python file checks the PYTEST_CURRENT_TEST variable, decodes base64 "
                "data and starts it through a process call. Skipping the step under test keeps "
                "the package's own test runs clean while the step runs for users."
            ),
            recommendation=(
                "Do not install this release. Decode the blob and compare the release with the "
                "tagged source of the project."
            ),
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".py",),
        ),
        RuleSpec(
            id=R_FEED_EXEC,
            category="install_payload",
            severity=Severity.HIGH,
            title="Remote feed with tunnel-bypass header is passed to an undeclared module",
            description=(
                "A JavaScript file sends the platform to a remote host with the "
                "bypass-tunnel-reminder header and passes data in an array to a module that "
                "package.json does not declare. Code that is not in the manifest is not covered "
                "by dependency review."
            ),
            recommendation="Do not install this package. Check the undeclared module.",
            capability=Capability.NETWORK_EGRESS,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".js", ".mjs", ".cjs", ".ts"),
        ),
        RuleSpec(
            id=R_EXTCONF,
            category="install_payload",
            severity=Severity.HIGH,
            title="Gem extconf.rb reads credential or wallet files and uses the network",
            description=(
                "A gem native-extension build script names credential or wallet files and also "
                "contacts the network. extconf.rb runs at gem install time with the user's rights."
            ),
            recommendation="Do not install this gem. Read extconf.rb and the Makefile it writes.",
            capability=Capability.NETWORK_EGRESS,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".rb",),
        ),
        RuleSpec(
            id=R_STORE_SINK,
            category="secrets",
            severity=Severity.HIGH,
            title="Source reads a browser or wallet store and names a webhook or topic endpoint",
            description=(
                "One source file reads browser data (Local Storage, Login Data, cookies) or "
                "wallet extension data and names a Discord webhook, webhook.site, ntfy or "
                "similar endpoint. Such endpoints take whatever is posted without an account."
            ),
            recommendation="Do not install this package. Check what the file sends and where.",
            capability=Capability.NETWORK_EGRESS,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=_STORE_SUFFIXES,
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        ev: dict[str, list[Evidence]] = {r.id: [] for r in self.rules}
        for f in index.files:
            if is_test_path(f.relpath):
                continue
            text = f.text
            if f.suffix == ".py" and "PYTEST_CURRENT_TEST" in text:
                if _PY_B64.search(text) and _PY_PROC.search(text):
                    g = next(
                        (
                            m for m in _PY_TEST_GUARD.finditer(text)
                            if not _reads_test_name(text, m)
                            and _guard_reaches_stage(text, m.start())
                        ),
                        None,
                    )
                    if g:
                        ev[R_STAGE_ONCE].append(f.evidence_for_span(g.start(), g.end()))
            is_js = f.suffix in (".js", ".mjs", ".cjs", ".ts")
            if is_js and "bypass-tunnel-reminder" in text.lower():
                h = _first(_JS_HEADER, f)
                if h and _JS_PLATFORM.search(text):
                    declared = _declared_deps(index, f.relpath)
                    for m in _JS_REQUIRE.finditer(text):
                        mod = m.group(2)
                        bare = mod.removeprefix("node:")
                        if declared is None or mod in declared or bare in _NODE_BUILTINS:
                            continue
                        call = re.search(
                            rf"(?<![\w.]){re.escape(m.group(1))}\(\s{{0,4}}\[[^\]\n]{{1,120}}\]"
                            r"\s{0,4}\)",
                            text,
                        )
                        if call:
                            ev[R_FEED_EXEC].append(f.evidence_for_span(h.start(), h.end()))
                            ev[R_FEED_EXEC].append(f.evidence_for_span(call.start(), call.end()))
                            break
            if f.suffix == ".rb" and f.relpath.rsplit("/", 1)[-1] == "extconf.rb":
                p = _RB_SECRET_PATH.search(text)
                if p and _RB_NET.search(text):
                    ev[R_EXTCONF].append(f.evidence_for_span(p.start(), p.end()))
            if f.suffix in _STORE_SUFFIXES:
                s = _STORE.search(text)
                if s:
                    k = _SINK.search(text)
                    if k:
                        ev[R_STORE_SINK].append(f.evidence_for_span(s.start(), s.end()))
                        ev[R_STORE_SINK].append(f.evidence_for_span(k.start(), k.end()))
        return ScanResult(
            findings=[_finding_from_rule(r, ev[r.id]) for r in self.rules if ev[r.id]]
        )
