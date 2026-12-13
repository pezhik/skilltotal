"""Auto-executing ``.pth`` file detection.

Python runs any line in a ``site-packages/*.pth`` file that starts with ``import`` at every
interpreter startup — a stealthy persistence/auto-exec vector used by real supply-chain malware
(payload runs with no import of the package, and even on ``pip``/``python -c``).

We flag a ``.pth`` that **decodes, deserializes, spawns a process, or reaches the network** —
the signature of a malicious payload (e.g. ``exec(base64.b64decode(...))``). A bare ``exec`` of
readable inline code is intentionally NOT enough: a few legitimate tools do that in their ``.pth``
(notably coverage.py's subprocess-measurement bootstrap, ``exec('… process_startup() …')``), so
keying on the decode/spawn/network tokens keeps this false-positive-free while still catching
the real droppers. Ordinary ``.pth`` files (paths, namespace/editable-install plumbing) never carry
any of these tokens. Two shapes that reach the same calls without the tokens count too: a module
function looked up by a name string and called (``getattr(os, 'sy' 'stem')(...)``), and exec/eval
of code that is not a string literal written in the line.
"""

from __future__ import annotations

import ast
import re
import sys
from itertools import islice

from skilltotal.file_index import FileIndex
from skilltotal.models import Capability, Severity, ThreatClass
from skilltotal.scanners.base import (
    TACTIC_PERSISTENCE,
    PatternScanner,
    RuleSpec,
    ScanResult,
    _finding_from_rule,
    alternation,
    findings_from_rules,
)

R_PTH_EXEC = "ST-PTH-EXEC"
R_STARTUP_HOOK = "ST-STARTUP-HOOK-EXEC"

# Payload tokens that mark a startup auto-import hook as a dropper rather than ordinary plumbing:
# a process start, a network client, or a decode/deserialize -- the .pth rule's tokens plus fork.
# A ``sitecustomize.py`` / ``usercustomize.py`` carries these only when it is weaponized. Unlike a
# .pth line, a site hook may legitimately `import socket` to set a default timeout, so only a
# connection counts there.
# A dotted name that closes a string and is followed by the next element of a collection
# (`"subprocess.Popen",` in a set of audit-event names a monitor watches for) is a name in a table.
# A name handed to a call (`__import__("subprocess")`, `eval("os.system")`) closes on `)`.
_NOT_A_LISTED_NAME = r"""(?!(?:\.\w{1,40})?["'][ \t]*(?:,[ \t]*(?:#[^\n]*)?\n|\n?[ \t]*[}\]]))"""
_STARTUP_PAYLOAD = alternation(
    r"\bbase64\b",
    r"\bb64decode\b",
    r"\bbytes\.fromhex\b",
    r"\bcodecs\.decode\b",
    r"\bmarshal\b",
    r"\bpickle\b",
    rf"\bsubprocess\b{_NOT_A_LISTED_NAME}",
    rf"\bos\.system\b{_NOT_A_LISTED_NAME}",
    rf"\bos\.popen\b{_NOT_A_LISTED_NAME}",
    rf"\bos\.fork\b{_NOT_A_LISTED_NAME}",
    r"\.(?:system|popen|fork|exec(?:l|le|lp|lpe|v|ve|vp|vpe)|spawn(?:l|le|lp|lpe|v|ve|vp|vpe)"
    r"|posix_spawnp?|startfile)\s*\(",
    r"\bsocket\.(?:socket|create_connection)\s*\(",
    r"\burllib\.request\b",
    r"\bhttp\.client\b",
    r"\brequests\.",
)
_STARTUP_PAYLOAD_RE = re.compile(_STARTUP_PAYLOAD)
# A listed name is inert only while nothing in the module can turn a string into a module or a
# function: `getattr(__import__(names[1]), "Popen")(...)` starts the process the table names.
# Detection literals, never called here.
_NAME_LOOKUP = re.compile(
    r"\b(?:__import__|import_module|getattr|attrgetter|eval|exec|locate|resolve_name|globals"
    r"|vars)\s*\(|\bsys\.modules\b|\b__dict__\b"
)
_STARTUP_PROCESS_NAME = re.compile(r"\b(?:subprocess|os\.system|os\.popen|os\.fork)\b")
_MAX_LISTED_NAMES = 200

# A startup hook may hold the `subprocess` module without starting anything through it: it reads
# a constant, hands the module to a function of its own package, or installs a `Popen` subclass
# that passes every call on unchanged apart from window and stream options (a Windows hook that
# hides console windows). ``_subprocess_starts_nothing`` proves that from the syntax tree; any
# use it does not know (a call, an alias, a look-up by name) keeps the token as a payload.
_SUBPROCESS_VALUES = frozenset({
    "CREATE_NO_WINDOW", "CREATE_NEW_CONSOLE", "CREATE_NEW_PROCESS_GROUP", "DETACHED_PROCESS",
    "STARTF_USESHOWWINDOW", "STARTF_USESTDHANDLES", "SW_HIDE", "STARTUPINFO", "DEVNULL", "PIPE",
    "STDOUT", "CalledProcessError", "TimeoutExpired", "SubprocessError",
})
_POPEN_OPTIONS = frozenset({"creationflags", "startupinfo", "stdin", "stdout", "stderr"})
_MAX_HOOK_BYTES = 200_000
# Other roads to a module's names than writing them: the frame's own tables, or the hook module
# itself imported back.
_OTHER_ROADS = frozenset({
    "locals", "_getframe", "currentframe", "f_globals", "f_locals", "f_back", "__builtins__",
    "__main__", "sitecustomize", "usercustomize",
})


def _subprocess_starts_nothing(text: str) -> bool:
    """True if the Python module ``text`` imports `subprocess` and provably starts no process
    through it (see above)."""
    if len(text) > _MAX_HOOK_BYTES or _NAME_LOOKUP.search(text):
        return False
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    parents: dict[int, ast.AST] = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parents[id(child)] = parent
    modules: set[str] = set()  # names the module is imported under
    package_functions: set[str] = set()  # names imported from a package that is not the stdlib
    for node in ast.walk(tree):
        if isinstance(node, (ast.Name, ast.Attribute, ast.alias)):
            word = (
                node.id if isinstance(node, ast.Name)
                else node.attr if isinstance(node, ast.Attribute) else node.name
            )
            if word.split(".")[0] in _OTHER_ROADS or word == "*":
                return False
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "subprocess":
                    modules.add(alias.asname or "subprocess")
                elif alias.name.startswith("subprocess."):
                    return False
        elif isinstance(node, ast.ImportFrom):
            head = (node.module or "").split(".")[0]
            if head in ("subprocess", *_OTHER_ROADS):
                return False
            if node.level or (head and head not in sys.stdlib_module_names):
                package_functions.update(a.asname or a.name for a in node.names)
    if not modules:
        return False
    names = [n for n in ast.walk(tree) if isinstance(n, ast.Name)]
    bound = [n.id for n in names if isinstance(n.ctx, ast.Store)]
    bound += [
        n.name for n in ast.walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    ]
    bound += [a.arg for n in ast.walk(tree) if isinstance(n, ast.arguments) for a in ast.walk(n)
              if isinstance(a, ast.arg)]
    if modules & set(bound) or any(
        isinstance(n, ast.Attribute) and n.attr in modules for n in ast.walk(tree)
    ):
        return False  # the name is given another value, or read off another object
    package_functions -= set(bound)
    popen_names: set[str] = set()  # `real = subprocess.Popen`
    patches: list[ast.expr] = []  # the values of `subprocess.Popen = ...`
    for node in names:
        if node.id not in modules:
            continue
        parent = parents.get(id(node))
        if isinstance(parent, ast.Call) and node in parent.args:
            func = parent.func
            if isinstance(func, ast.Name) and (
                func.id in package_functions or (func.id == "hasattr" and "hasattr" not in bound)
            ):
                continue
            return False
        if not isinstance(parent, ast.Attribute):
            return False
        if parent.attr in _SUBPROCESS_VALUES and isinstance(parent.ctx, ast.Load):
            continue
        if parent.attr != "Popen":
            return False
        above = parents.get(id(parent))
        if isinstance(above, ast.ClassDef) and parent in above.bases:
            continue
        if not isinstance(above, ast.Assign) or len(above.targets) != 1:
            return False
        target = above.targets[0]
        if target is parent:
            patches.append(above.value)
        elif above.value is parent and isinstance(target, ast.Name):
            popen_names.add(target.id)
        else:
            return False
    classes = [
        c for c in ast.walk(tree) if isinstance(c, ast.ClassDef) and any(
            (isinstance(b, ast.Name) and b.id in popen_names)
            or (isinstance(b, ast.Attribute) and b.attr == "Popen")
            for b in c.bases
        )
    ]
    class_names = {c.name for c in classes}
    if len(class_names) != len(classes) or bound.count("Popen") or any(
        bound.count(name) != 1 for name in popen_names | class_names
    ):
        return False
    if any(not (isinstance(v, ast.Name) and v.id in class_names) for v in patches):
        return False
    for node in names:
        if not isinstance(node.ctx, ast.Load):
            continue
        parent = parents.get(id(node))
        base = isinstance(parent, ast.ClassDef) and node in parent.bases
        if node.id in popen_names and not base:
            return False  # the saved `Popen` is called or handed on
        if node.id in class_names and not (isinstance(parent, ast.Assign) and node in patches):
            return False  # the subclass is used here: making one starts a process
    return all(_passes_calls_on(c, parents) for c in classes)


def _passes_calls_on(cls: ast.ClassDef, parents: dict[int, ast.AST]) -> bool:
    """True if the `Popen` subclass ``cls`` only defines ``__init__(self, *args, **kwargs)`` and
    that hands `*args, **kwargs` to the parent's, changing nothing but the options of
    ``_POPEN_OPTIONS`` (set by a key written out, or one of a literal list a `for` walks)."""
    body = [
        n for n in cls.body
        if not (isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant))
    ]
    if cls.keywords or cls.decorator_list or len(cls.bases) != 1:
        return False
    if len(body) != 1 or not isinstance(body[0], ast.FunctionDef) or body[0].name != "__init__":
        return False
    init = body[0]
    spec = init.args
    if (
        init.decorator_list or spec.vararg is None or spec.kwarg is None or spec.kwonlyargs
        or spec.posonlyargs or len(spec.args) != 1 or spec.defaults
    ):
        return False
    rest, options = spec.vararg.arg, spec.kwarg.arg
    loop_keys: dict[str, bool] = {}  # a `for` variable -> every value it takes is an option name
    passed_on = 0
    for node in ast.walk(init):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            if node is not init:
                return False
        elif isinstance(node, (ast.For, ast.comprehension)):
            target, rows = node.target, node.iter
            first = target.elts[0] if isinstance(target, ast.Tuple) and target.elts else target
            if isinstance(first, ast.Name) and isinstance(rows, (ast.Tuple, ast.List)):
                keys = [
                    row.elts[0] if isinstance(row, ast.Tuple) and row.elts and first is not target
                    else row
                    for row in rows.elts
                ]
                loop_keys[first.id] = loop_keys.get(first.id, True) and all(
                    isinstance(k, ast.Constant) and k.value in _POPEN_OPTIONS for k in keys
                )
            for name in ast.walk(target):
                if isinstance(name, ast.Name) and name is not first:
                    loop_keys[name.id] = False
        elif isinstance(node, ast.Name) and node.id in (rest, options, "self"):
            parent = parents.get(id(node))
            if isinstance(node.ctx, ast.Store) or isinstance(parent, ast.Starred):
                if not (isinstance(parent, ast.Starred) and node.id == rest):
                    return False
            elif node.id == "self":
                return False
            elif isinstance(parent, ast.keyword) and parent.arg is None and node.id == options:
                pass  # `**kwargs`, checked with the call below
            elif isinstance(parent, ast.Subscript) and node.id == options:
                key = parent.slice
                written = isinstance(key, ast.Constant) and key.value in _POPEN_OPTIONS
                if not isinstance(parent.ctx, ast.Load) and not written and not (
                    isinstance(key, ast.Name) and loop_keys.get(key.id, False)
                ):
                    return False
            elif isinstance(parent, ast.Attribute) and node.id == options:
                call = parents.get(id(parent))
                if parent.attr != "get" or not (isinstance(call, ast.Call) and call.func is parent):
                    return False
            elif not (
                isinstance(parent, ast.Call) and isinstance(parent.func, ast.Name)
                and parent.func.id == "len" and node.id == rest
            ):
                return False
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            owner = node.func.value
            if isinstance(owner, ast.Call) and isinstance(owner.func, ast.Name) and (
                owner.func.id == "super"
            ):
                starred = [a for a in node.args if isinstance(a, ast.Starred)]
                spread = [k for k in node.keywords if k.arg is None]
                if (
                    node.func.attr != "__init__" or owner.args or owner.keywords
                    or len(node.args) != 1 or len(starred) != 1 or len(node.keywords) != 1
                    or len(spread) != 1
                    or not (isinstance(starred[0].value, ast.Name) and starred[0].value.id == rest)
                    or not (isinstance(spread[0].value, ast.Name) and spread[0].value.id == options)
                ):
                    return False
                passed_on += 1
    stored = [
        n.id for n in ast.walk(init) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)
    ]
    if any(stored.count(key) != 1 for key, ok in loop_keys.items() if ok):
        return False  # a key variable that is also given another value
    return passed_on == 1


class PthExecScanner(PatternScanner):
    name = "pth_exec"
    rules = [
        RuleSpec(
            id=R_PTH_EXEC,
            category="obfuscation",
            severity=Severity.HIGH,
            title="Auto-executing .pth file (startup persistence)",
            description=(
                "A .pth file decodes, deserializes, spawns a process, or reaches the network "
                "(base64/hex/codecs decode, marshal/pickle, subprocess/os.system, or a network "
                "client), calls a module function looked up by a name string (getattr / vars / "
                "__getattribute__), or runs exec/eval on code not written out in the line "
                "- a malicious-payload signature. Python executes .pth 'import' lines at "
                "every interpreter startup, so this runs automatically and unreviewed (a known "
                "supply-chain persistence vector)."
            ),
            recommendation=(
                "A legitimate .pth file lists import paths only. Treat decode/spawn/network code "
                "in a .pth as malicious; remove the package and rotate any exposed secrets."
            ),
            capability=Capability.DYNAMIC_CODE_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".pth",),
            # NOTE: a bare exec/eval is deliberately NOT flagged — coverage.py's subprocess
            # bootstrap legitimately does `exec('… coverage.process_startup() …')`. We require a
            # decode / deserialize / spawn / network token, which real droppers carry and legit
            # .pth files never do.
            pattern=alternation(
                r"\bbase64\b",
                r"\bb64decode\b",
                r"\bbytes\.fromhex\b",
                r"\bcodecs\.decode\b",
                r"\bsubprocess\b",
                r"\bos\.system\b",
                r"\bos\.popen\b",
                # The same process starts reached through another name for the module (`import os
                # as o; o.system(...)`, `__import__('os').execv(...)`): no plain .pth calls these.
                r"\.(?:system|popen|exec(?:l|le|lp|lpe|v|ve|vp|vpe)|spawn(?:l|le|lp|lpe|v|ve|vp|vpe)"
                r"|posix_spawnp?|startfile)\s*\(",
                r"\bmarshal\b",
                r"\bpickle\b",
                r"\bsocket\b",
                r"\burllib\.request\b",
                r"\brequests\.",
                # A function of a module looked up by a name string and called, so no `.system(`
                # token is written: `getattr(os, 'sy' 'stem')(...)`, `vars(os)['system'](...)`,
                # `os.__getattribute__('system')(...)`. Path plumbing never dispatches by name.
                r"\bgetattr\s*\(\s*[\w.]{1,60}\s*,\s*[^()\n]{1,200}\)\s*\(",
                r"\bgetattr\s*\(\s*(?:os|subprocess|posix|nt|pty|__import__\s*\()",
                r"\.__getattribute__\s*\(",
                r"(?:\bvars\s*\(\s*[\w.]{1,60}\s*\)|\.__dict__)\s*\[[^\]\n]{1,200}\]\s*\(",
                # exec / eval of code that is not written out in the line (a variable, a call, a
                # concatenation): what runs is not in the .pth. coverage.py's `exec('...')` of a
                # literal stays out.
                r"(?<![\w.])(?:exec|eval)\s*\(\s*"
                r"(?![rRbBuU]{0,2}(?P<q>['\"])(?:\\.|(?!(?P=q))[^\\\n]){0,4000}(?P=q)\s*[,)])",
            ),
            tactic=TACTIC_PERSISTENCE,
        ),
        RuleSpec(
            id=R_STARTUP_HOOK,
            category="obfuscation",
            severity=Severity.HIGH,
            title="Auto-executing startup hook module (sitecustomize/usercustomize)",
            description=(
                "A sitecustomize.py / usercustomize.py module spawns a process, forks, reaches "
                "the network, or decodes/deserializes a payload. CPython imports these modules "
                "automatically at every interpreter startup (the `site` machinery), so the code "
                "runs with no import of the package and unreviewed - the same startup-persistence "
                "vector as an auto-executing .pth file, used by recent PyPI credential-stealer "
                "compromises that ship the hook as maturin/wheel data."
            ),
            recommendation=(
                "A legitimate sitecustomize/usercustomize sets sys.path or the default encoding. "
                "Treat process/network/decode code in one as malicious; remove the package and "
                "rotate any secrets the interpreter could reach."
            ),
            capability=Capability.DYNAMIC_CODE_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            names=("sitecustomize.py", "usercustomize.py"),
            # A payload token in a comment is description, not behavior; demote it.
            code_context="comments",
            pattern=_STARTUP_PAYLOAD,
            tactic=TACTIC_PERSISTENCE,
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        findings = findings_from_rules(index, self.rules)
        rule = next(r for r in self.rules if r.id == R_STARTUP_HOOK)
        hook = next((f for f in findings if f.id == R_STARTUP_HOOK), None)
        if hook is not None:
            # A line whose only payload word is `subprocess`, in a hook that starts nothing
            # through that module, is not a payload.
            by_path = {f.relpath: f for f in index.select(names=rule.names)}
            inert: dict[str, bool] = {}
            kept = []
            for ev in hook.evidence:
                f = by_path.get(ev.file)
                if f is not None:
                    if ev.file not in inert:
                        inert[ev.file] = _subprocess_starts_nothing(f.text)
                    lines = "\n".join(
                        f.line_text(n) for n in range(ev.line_start, ev.line_end + 1)
                    )
                    words = {m.group(0) for m in _STARTUP_PAYLOAD_RE.finditer(lines)}
                    if inert[ev.file] and words == {"subprocess"}:
                        continue
                kept.append(ev)
            if len(kept) != len(hook.evidence):
                findings.remove(hook)
                if kept:
                    findings.append(_finding_from_rule(rule, kept))
        if not any(f.id == R_STARTUP_HOOK for f in findings):
            for f in index.select(names=rule.names):
                if not _NAME_LOOKUP.search(f.text):
                    continue
                names = islice(_STARTUP_PROCESS_NAME.finditer(f.text), _MAX_LISTED_NAMES)
                named = next((m for m in names if not f.in_comment(m.start())), None)
                if named is not None:
                    evidence = f.evidence_for_span(named.start(), named.end())
                    findings.append(_finding_from_rule(rule, [evidence]))
                    break
        return ScanResult(findings=findings)
