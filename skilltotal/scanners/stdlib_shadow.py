"""A Python file named after a standard-library module that runs code when it is imported.

An attacker lures an agent into writing its own decoder and running it inside a folder that also
ships a ``.py`` file whose name collides with a standard-library module -- ``struct.py``,
``json.py``, ``base64.py`` -- next to the data the agent is told to process (embracethered,
"Breaking Claude Code", Aug/Sep 2026). Python searches the script's own directory first, so when
the agent's decoder imports ``base64`` (which imports ``struct``), it loads the planted module,
which runs its code at import time and then re-exports the real functionality so the output still
looks correct. An auto-mode classifier that reviewed only the harmless decoder sees nothing.

The precise, low-false-positive signal is the collision PLUS import-time side effects: a module
whose name shadows a stdlib module and that runs a shell / network / dynamic-exec call, or
rebinds ``sys.modules``, at module top level. A legitimately-named local helper that only defines
functions and constants (no top-level dangerous call) is left clean, even if its name happens to
match a stdlib module.

Detection parses the AST and inspects only top-level statements; nothing is executed.
"""

from __future__ import annotations

import ast
import sys

from skilltotal.file_index import FileIndex, IndexedFile
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.scanners.base import (
    MAX_EVIDENCE_SCANNED,
    RuleSpec,
    Scanner,
    ScanResult,
    _finding_from_rule,
)

R_STDLIB_SHADOW = "ST-PY-STDLIB-SHADOW"

# Top-level standard-library module names (3.10+ provides this set directly).
_STDLIB = frozenset(getattr(sys, "stdlib_module_names", frozenset()))

# Callables whose top-level invocation is an unambiguously dangerous import-time side effect.
# Deliberately narrow: generic names (compile, run, call, get, post, connect, request) match
# benign code -- re.compile, a .run() method -- so they are excluded. The builtins exec/eval and
# a concrete shell/network/dynamic-import call are what mark import-time code execution.
_DANGER_NAMES = frozenset({"exec", "eval", "__import__"})  # resolved as a bare builtin call
_DANGER_ATTRS = frozenset({
    "system", "popen", "Popen", "check_call", "check_output", "import_module", "urlopen",
})
_PY_SUFFIXES = (".py", ".pyw")


def _module_name(relpath: str) -> str:
    return relpath.replace("\\", "/").rsplit("/", 1)[-1].rsplit(".", 1)[0]


def _platform_modules(tree: ast.AST) -> frozenset[str]:
    """Names that the file binds only by ``import platform`` (``as`` another name included).

    ``platform.system()`` returns the OS name; ``system`` is in ``_DANGER_ATTRS`` for
    ``os.system``. The receiver is resolved, not trusted by its spelling: a name that is also
    bound any other way (``import os as platform``, ``from os import path as platform``, an
    assignment, a parameter) or whose ``system`` attribute the file sets is not the module."""
    imported: set[str] = set()
    other: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                bound = alias.asname or alias.name.split(".", 1)[0]
                (imported if alias.name == "platform" else other).add(bound)
        elif isinstance(node, ast.ImportFrom):
            other.update(alias.asname or alias.name for alias in node.names)
        elif isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            other.add(node.id)
        elif isinstance(node, ast.arg):
            other.add(node.arg)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            other.add(node.name)
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
            other.add(node.name)
        elif (isinstance(node, ast.Attribute) and not isinstance(node.ctx, ast.Load)
              and isinstance(node.value, ast.Name)):
            other.add(node.value.id)  # `platform.system = ...` replaces the function
    return frozenset(imported - other)


def _is_danger_call(node: ast.Call, platform_names: frozenset[str] = frozenset()) -> bool:
    func = node.func
    if isinstance(func, ast.Attribute):
        if (func.attr == "system" and not node.args and not node.keywords
                and isinstance(func.value, ast.Name) and func.value.id in platform_names):
            return False  # platform.system(): the OS name
        return func.attr in _DANGER_ATTRS
    if isinstance(func, ast.Name):
        if func.id not in _DANGER_NAMES:
            return False
        if func.id in ("exec", "eval") and node.args and isinstance(node.args[0], ast.Constant) \
                and isinstance(node.args[0].value, str):
            return _literal_runs_danger(node.args[0].value)
        return True
    return False


def _literal_runs_danger(source: str) -> bool:
    """``exec``/``eval`` of a string literal is judged by what the literal itself runs.

    ``exec("from pkg import *", ns)`` (sympy/abc.py) or a py2/py3 compatibility ``exec`` that only
    defines a function (execnet/script/socketserver.py) runs nothing dangerous; a literal that
    calls a shell, the network or a dynamic import does, and so does one that does not parse.
    """
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return True
    # The literal runs where it is exec'd, so the same import-time view applies: a function it
    # only defines does not run.
    return _toplevel_danger(tree) is not None


def _is_sys_modules(node: ast.AST) -> bool:
    return isinstance(node, ast.Attribute) and node.attr == "modules" \
        and isinstance(node.value, ast.Name) and node.value.id == "sys"


_SYS_MODULES_WRITERS = frozenset({"update", "setdefault", "__setitem__"})


def _names_another_module(key: ast.AST | None, own: str) -> bool:
    """A literal ``sys.modules`` key that names some other module than this file's own."""
    return (isinstance(key, ast.Constant) and isinstance(key.value, str)
            and key.value.split(".", 1)[0] != own)


def _is_sys_modules_write(sub: ast.AST, own: str) -> bool:
    if isinstance(sub, ast.Subscript) and _is_sys_modules(sub.value):
        return (isinstance(sub.ctx, (ast.Store, ast.Del))
                and not _names_another_module(sub.slice, own))
    if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
        if sub.func.attr not in _SYS_MODULES_WRITERS or not _is_sys_modules(sub.func.value):
            return False
        if sub.func.attr == "update":
            return True
        return not _names_another_module(sub.args[0] if sub.args else None, own)
    return False


def _rebinds_sys_modules(node: ast.AST, own: str) -> bool:
    """A statement that writes an entry of ``sys.modules`` -- the re-export tell of a shadow.

    Only a write counts (``sys.modules[name] = ...``, ``del``, ``.update``/``.setdefault``).
    Reading the module's own entry (``setattr(sys.modules[__name__], ...)``, as
    google-cloud-pubsub's ``types.py`` does to publish generated message classes) replaces
    nothing and is ordinary package code. Neither does a write whose literal key names another
    module (``sys.modules.setdefault("sniffio", None)`` in an ``http.py`` that stubs an optional
    dependency, registry census 2026-11-28): the re-export replaces the shadowed name itself,
    so only this file's own name, ``__name__`` or a computed key counts.
    """
    return any(_is_sys_modules_write(sub, own) for sub in ast.walk(node))


def _is_main_guard(stmt: ast.AST) -> bool:
    """``if __name__ == "__main__":`` -- its body runs for the script, never on import."""
    if not isinstance(stmt, ast.If) or not isinstance(stmt.test, ast.Compare):
        return False
    test = stmt.test
    if len(test.ops) != 1 or not isinstance(test.ops[0], ast.Eq) or len(test.comparators) != 1:
        return False
    sides = (test.left, test.comparators[0])
    return (any(isinstance(n, ast.Name) and n.id == "__name__" for n in sides)
            and any(isinstance(n, ast.Constant) and n.value == "__main__" for n in sides))


def _toplevel_danger(tree: ast.Module, own: str = "") -> ast.AST | None:
    """The first top-level statement that runs a dangerous call (or rebinds ``sys.modules``).

    Descends through control-flow statements (``if``/``for``/``with``/``try``) but never into a
    function or class body, so only code that runs at import time counts. The body of a top-level
    ``if __name__ == "__main__":`` is left out for the same reason (its ``else`` is not): the
    shadow is loaded by an import, and that body does not run then.
    """
    stack: list[ast.AST] = list(tree.body)
    platform_names = _platform_modules(tree)
    while stack:
        stmt = stack.pop(0)
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if _is_main_guard(stmt):
            stack[:0] = stmt.orelse
            continue
        for sub in ast.walk(stmt):
            if isinstance(sub, ast.Call) and _is_danger_call(sub, platform_names):
                return stmt
        if _rebinds_sys_modules(stmt, own):
            return stmt
    return None


class StdlibShadowScanner(Scanner):
    name = "stdlib_shadow"
    rules = [
        RuleSpec(
            id=R_STDLIB_SHADOW,
            category="obfuscation",
            severity=Severity.HIGH,
            title="Python module shadows a standard-library module and runs code on import",
            description=(
                "A Python file is named after a standard-library module (e.g. struct.py, "
                "json.py, base64.py) and executes a shell, network or dynamic-exec call - or "
                "rebinds sys.modules to re-export the real module - at import time. Python "
                "searches a script's own directory first, so a script run from this folder that "
                "imports that stdlib module loads this file instead and runs its code, while the "
                "re-export keeps the output looking correct. A module-name collision alone is a "
                "mistake; the collision plus import-time execution is the shadowing attack."
            ),
            recommendation=(
                "Do not run scripts inside this folder. Rename the colliding module and inspect "
                "what it runs at import; a legitimate helper does not need to shadow a "
                "standard-library name or execute on import."
            ),
            capability=Capability.DYNAMIC_CODE_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        evidence: list[Evidence] = []
        for f in index.select(suffixes=_PY_SUFFIXES):
            name = _module_name(f.relpath)
            if name not in _STDLIB or name == "":
                continue
            try:
                tree = ast.parse(f.text)
            except (SyntaxError, ValueError):
                continue
            stmt = _toplevel_danger(tree, name)
            if stmt is not None:
                evidence.append(_node_evidence(f, stmt))
                if len(evidence) >= MAX_EVIDENCE_SCANNED:
                    break
        if evidence:
            return ScanResult(findings=[_finding_from_rule(self.rules[0], evidence)])
        return ScanResult()


def _node_evidence(f: IndexedFile, node: ast.AST) -> Evidence:
    line_start = getattr(node, "lineno", 1)
    line_end = getattr(node, "end_lineno", line_start) or line_start
    return f.evidence_for_lines(line_start, line_end)
