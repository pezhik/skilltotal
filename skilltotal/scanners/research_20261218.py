"""One shape from the 2026-12-18 research.

* ``ST-PY-GETATTR-SHELL-SINK``: a Python file asks the ``os`` / ``subprocess`` / ``posix`` module
  for a shell or process-start function by a name held in a string (``getattr(os, "sys" + "tem")``,
  ``getattr(importlib.import_module("o" + "s"), "system")``). Written as an attribute the call is
  ``os.system(...)``; looking it up by name keeps the name out of a plain-text search and out of
  the usual call rules. Only a name that folds to a known sink counts, so ``getattr(os, "getcwd")``
  and ``getattr(options, "system")`` stay silent.

Detection parses the file; nothing is run or imported.
"""

from __future__ import annotations

import ast

from skilltotal.file_index import FileIndex, IndexedFile, is_test_path
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule

R_GETATTR_SINK = "ST-PY-GETATTR-SHELL-SINK"

_MODULES = frozenset({"os", "subprocess", "posix", "nt", "pty"})
_SINKS = frozenset(
    {
        "system", "popen", "Popen", "run", "call", "check_call", "check_output",
        "getoutput", "getstatusoutput", "spawn", "execv", "execve", "execvp", "execl",
        "execlp", "spawnl", "spawnv", "spawnlp", "spawnvp", "posix_spawn", "fork",
        "forkpty", "startfile",
    }
)  # fmt: skip
_IMPORTERS = frozenset({"__import__", "import_module"})
# Functions one platform lacks. `getattr(os, "startfile", None)` asks whether this Python has it:
# the usual way to write that check, with the name in plain sight. Calling the result is still
# reported as shell execution (python_ast.py resolves the name).
_PLATFORM_ONLY = frozenset({"startfile", "fork", "forkpty", "posix_spawn"})
_MAX_NODES = 40_000
_MAX_LEN = 200


def _fold(node: ast.AST | None, names: dict[str, ast.expr], depth: int = 0) -> str | None:
    """The string a literal expression spells: constants, `+`, `"".join([...])`, names."""
    if node is None or depth > 8:
        return None
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else None
    if isinstance(node, ast.Name):
        return _fold(names.get(node.id), names, depth + 1)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _fold(node.left, names, depth + 1), _fold(node.right, names, depth + 1)
        if left is None or right is None or len(left) + len(right) > _MAX_LEN:
            return None
        return left + right
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "join"
        and len(node.args) == 1
        and isinstance(node.args[0], (ast.List, ast.Tuple))
    ):
        sep = _fold(node.func.value, names, depth + 1)
        parts = [_fold(e, names, depth + 1) for e in node.args[0].elts]
        if sep is None or any(p is None for p in parts):
            return None
        return sep.join(p for p in parts if p is not None)[:_MAX_LEN]
    return None


def _once_assigned(nodes: list[ast.AST]) -> dict[str, ast.expr]:
    seen: dict[str, list[ast.expr]] = {}
    for node in nodes:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            if isinstance(target, ast.Name):
                seen.setdefault(target.id, []).append(node.value)
    return {k: v[0] for k, v in seen.items() if len(v) == 1}


def _module_aliases(nodes: list[ast.AST]) -> set[str]:
    """Names bound by ``import os`` / ``import os as o`` (module names the check cares about)."""
    out: set[str] = set()
    for node in nodes:
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name in _MODULES:
                    out.add(a.asname or a.name)
    return out


def _is_module_expr(
    node: ast.AST, aliases: set[str], names: dict[str, ast.expr], depth: int = 0
) -> bool:
    if depth > 4:
        return False
    if isinstance(node, ast.Name):
        if node.id in aliases:
            return True
        bound = names.get(node.id)
        return bound is not None and _is_module_expr(bound, aliases, names, depth + 1)
    if isinstance(node, ast.Call) and node.args:
        func = node.func
        leaf = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        if leaf in _IMPORTERS:
            return _fold(node.args[0], names) in _MODULES
    return False


def _asks_if_present(node: ast.Call, aliases: set[str]) -> bool:
    """``getattr(os, "startfile", None)``: imported module, whole name, a None or False default."""
    if len(node.args) != 3:
        return False
    module, name, default = node.args
    return (
        isinstance(module, ast.Name)
        and module.id in aliases
        and isinstance(name, ast.Constant)
        and name.value in _PLATFORM_ONLY
        and isinstance(default, ast.Constant)
        and (default.value is None or default.value is False)
    )


def _getattr_evidence(f: IndexedFile) -> list[Evidence]:
    text = f.text
    if "getattr" not in text:
        return []
    try:
        tree = ast.parse(text, filename=f.relpath)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    nodes = list(ast.walk(tree))  # walked once: on a large module the walk is the cost
    names = _once_assigned(nodes)
    aliases = _module_aliases(nodes)
    out: list[Evidence] = []
    for count, node in enumerate(nodes):
        if count > _MAX_NODES or len(out) >= 5:
            break
        if not (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "getattr"
            and len(node.args) >= 2
        ):
            continue
        if _fold(node.args[1], names) not in _SINKS or _asks_if_present(node, aliases):
            continue
        if _is_module_expr(node.args[0], aliases, names):
            line = node.lineno
            out.append(f.evidence_for_lines(line, getattr(node, "end_lineno", line) or line))
    return out


class Research20261218Scanner(Scanner):
    name = "research_20261218"
    rules = [
        RuleSpec(
            id=R_GETATTR_SINK,
            category="obfuscation",
            severity=Severity.HIGH,
            title="Python looks up a shell or process function on os/subprocess by name",
            description=(
                "A Python file calls getattr() on the os, subprocess or posix module with a name "
                "that spells a shell or process-start function (system, popen, Popen, run, ...). "
                "Written as an attribute the call would be os.system(...); the name lookup keeps "
                "the function out of a plain-text search and the usual call rules."
            ),
            recommendation=(
                "Read what the looked-up function is called with and remove the script if the "
                "command is not one the component documents."
            ),
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".py",),
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        ev: list[Evidence] = []
        for f in index.files:
            if f.suffix != ".py" or is_test_path(f.relpath):
                continue
            ev.extend(_getattr_evidence(f))
        return ScanResult(findings=[_finding_from_rule(self.rules[0], ev)] if ev else [])
