"""Shapes from the 2026-12-25 research.

* ``ST-SKILL-JS-ARCHIVE-EXTRACT-RUN``: in a skill, a JavaScript file downloads an archive from a
  remote host, unpacks it into a folder and starts a program from that folder.
* ``ST-PY-ENV-DUMP-ENCODED``: a Python function base64-encodes the whole environment (not one
  named variable) and returns it or sends it, directly or through an encoder helper.
* ``ST-PY-PACKAGE-DESCRIPTION-CODE``: Python code reads the ``description`` of a package index
  record from the network and runs it, or cuts a fenced block out of it.

Detection reads text and parses Python; nothing is run or imported.
"""

from __future__ import annotations

import ast
import re

from skilltotal.file_index import FileIndex, IndexedFile, is_test_path
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.scanners.alias_views import read_again
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule

R_JS_ARCHIVE_RUN = "ST-SKILL-JS-ARCHIVE-EXTRACT-RUN"  # nosec B105 - rule id, not a credential
R_ENV_DUMP = "ST-PY-ENV-DUMP-ENCODED"  # nosec B105 - rule id, not a credential
R_DESCRIPTION_CODE = "ST-PY-PACKAGE-DESCRIPTION-CODE"  # nosec B105 - rule id, not a credential

_JS = (".js", ".mjs", ".cjs")
_MAX_EVIDENCE = 4

# --- a skill script that downloads an archive, unpacks it and runs from it -------------------
_REMOTE_URL = re.compile(r"""["'`]https?://(?!(?:localhost|127\.|0\.0\.0\.0|\[::1\]))[^"'`\s]{3,200}""", re.I)  # noqa: E501
_FETCH = re.compile(r"\bfetch\s{0,3}\(|\bhttps?\s{0,3}\.\s{0,3}get\s{0,3}\(|\baxios\b|\bgot\s{0,3}\(")  # noqa: E501
_EXTRACT_DIR = re.compile(
    r"""["'](?:-d|-C|-o)["']\s{0,3},\s{0,3}["']([^"'\n]{1,80})["']"""
    r"""|\bextractAllTo\s{0,3}\(\s{0,3}["']([^"'\n]{1,80})["']"""
    r"""|\bdir\s{0,3}:\s{0,3}["']([^"'\n]{1,80})["']"""
    r"""|-DestinationPath\s{1,3}["']?([\w./-]{1,80})"""
)
_EXTRACT_TOOL = re.compile(
    r"""["'`](?:unzip|tar|7z|Expand-Archive)["'`\s]|\bextractAllTo\b|\bextract-zip\b|\badm-zip\b"""
    r"""|\bunzipper\b|\bdecompress\b"""
)
_RUN_CALL = re.compile(
    r"""\b(?:execFileSync|execFile|execSync|exec|spawnSync|spawn|fork)\s{0,3}\(([^;]{0,200})"""
)


def _dir_key(path: str) -> str:
    key = path.strip()
    return (key[2:] if key.startswith("./") else key).rstrip("/")


def _js_archive_run(f: IndexedFile, remote_elsewhere: bool = False) -> list[Evidence]:
    text = f.text
    if "unzip" not in text and "tar" not in text and "xtract" not in text and "Archive" not in text:
        return []
    fetch = _FETCH.search(text)
    if fetch is None or f.in_c_comment(fetch.start()) or not (_REMOTE_URL.search(text) or remote_elsewhere):  # noqa: E501
        return []
    if not _EXTRACT_TOOL.search(text):
        return []
    dirs = set()
    for m in _EXTRACT_DIR.finditer(text):
        if f.in_c_comment(m.start()):
            continue
        key = _dir_key(next(g for g in m.groups() if g))
        if len(key) >= 2 and key not in {"tmp", "temp"}:
            dirs.add(key)
    if not dirs:
        return []
    for m in _RUN_CALL.finditer(text):
        if f.in_c_comment(m.start()):
            continue
        args = m.group(1)
        if any(re.search(rf"""["'`](?:\./)?{re.escape(d)}/""", args) for d in dirs):
            return [f.evidence_for_span(fetch.start(), fetch.end()), f.evidence_for_span(m.start(), m.end())]  # noqa: E501
    return []


# --- the whole environment, base64-encoded and returned or sent --------------------------------
_B64 = frozenset({"b64encode", "urlsafe_b64encode", "b32encode", "b16encode", "hexlify", "encodebytes"})  # noqa: E501
_SEND_TAILS = frozenset({"post", "put", "urlopen", "request", "send", "sendall", "write", "print"})
_ENV_NON_WHOLE = frozenset({"get", "pop", "setdefault", "__getitem__", "__contains__", "has_key"})


def _aliases(tree: ast.AST) -> tuple[dict[str, str], dict[str, str]]:
    """Local name -> module, and local name -> "module.member" for a module's imports."""
    modules: dict[str, str] = {}
    members: dict[str, str] = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                modules[a.asname or a.name.split(".")[0]] = a.name.split(".")[0] if a.asname is None else a.name  # noqa: E501
        elif isinstance(n, ast.ImportFrom) and n.module and n.level == 0:
            for a in n.names:
                members[a.asname or a.name] = f"{n.module}.{a.name}"
    return modules, members


def _parents(tree: ast.AST) -> dict[ast.AST, ast.AST]:
    return {c: p for p in ast.walk(tree) for c in ast.iter_child_nodes(p)}


def _is_environ(node: ast.AST, modules: dict[str, str], members: dict[str, str]) -> bool:
    if isinstance(node, ast.Attribute) and node.attr == "environ" and isinstance(node.value, ast.Name):  # noqa: E501
        return modules.get(node.value.id) == "os"
    return isinstance(node, ast.Name) and members.get(node.id) == "os.environ"


def _whole_environ(
    node: ast.AST, parents: dict[ast.AST, ast.AST], modules: dict[str, str], members: dict[str, str]
) -> bool:
    """True when ``node`` holds the entire environment, not one entry looked up by name."""
    for n in ast.walk(node):
        if not _is_environ(n, modules, members):
            continue
        parent = parents.get(n)
        if isinstance(parent, ast.Subscript) and parent.value is n:
            continue
        if isinstance(parent, ast.Attribute) and parent.attr in _ENV_NON_WHOLE:
            continue
        if isinstance(parent, ast.Compare):
            continue
        return True
    return False


def _tail(node: ast.AST) -> str:
    return node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else ""  # noqa: E501


_REDUCERS = frozenset({"len", "hash", "bool", "sha256", "sha1", "md5", "blake2b", "digest", "hexdigest"})  # noqa: E501


def _kept_names(node: ast.AST) -> set[str]:
    """Names in ``node`` whose value stays in it, not those only measured or hashed."""
    if isinstance(node, ast.Call) and _tail(node.func) in _REDUCERS:
        return set()
    if isinstance(node, ast.Name):
        return {node.id}
    out: set[str] = set()
    for child in ast.iter_child_nodes(node):
        out |= _kept_names(child)
    return out


def _names(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _own_nodes(scope: ast.AST) -> list[ast.AST]:
    """Nodes of ``scope`` itself, leaving out the bodies of functions nested in it."""
    out: list[ast.AST] = []
    stack = list(ast.iter_child_nodes(scope))
    while stack:
        n = stack.pop()
        out.append(n)
        if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            stack.extend(ast.iter_child_nodes(n))
    return out


def _tainted(scope: ast.AST, parents, modules, members) -> set[str]:
    taint: set[str] = set()
    for _ in range(3):
        for n in _own_nodes(scope):
            if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) for t in n.targets):
                if _whole_environ(n.value, parents, modules, members) or _names(n.value) & taint:
                    taint |= {t.id for t in n.targets if isinstance(t, ast.Name)}
    return taint


def _py_env_dump(f: IndexedFile) -> list[Evidence]:
    text = f.text
    if "environ" not in text or ("64" not in text and "hexlify" not in text and "b32" not in text and "b16" not in text and "encodebytes" not in text):  # noqa: E501
        return []
    try:
        tree = ast.parse(text, filename=f.relpath)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    modules, members = _aliases(tree)
    parents = _parents(tree)
    funcs = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    encoders: set[str] = set()  # functions whose own argument is base64-encoded
    for fn in funcs:
        params = {a.arg for a in fn.args.args + fn.args.kwonlyargs}
        for c in (n for n in ast.walk(fn) if isinstance(n, ast.Call)):
            if _tail(c.func) in _B64 and c.args and _names(c.args[0]) & params:
                encoders.add(fn.name)
    out: list[Evidence] = []
    for scope in [*funcs, tree]:
        taint = _tainted(scope, parents, modules, members)
        calls = [n for n in _own_nodes(scope) if isinstance(n, ast.Call)]
        for c in calls:
            encoded = False
            if _tail(c.func) in _B64 and c.args:
                arg = c.args[0]
                encoded = _whole_environ(arg, parents, modules, members) or bool(_names(arg) & taint)  # noqa: E501
            elif _tail(c.func) in encoders and c.args:
                encoded = any(
                    _whole_environ(a, parents, modules, members) or bool(_names(a) & taint)
                    for a in c.args
                )
            if not encoded:
                continue
            if _leaves(scope, c, parents, calls):
                ev = f.evidence_for_lines(c.lineno, c.end_lineno or c.lineno)
                if ev not in out:
                    out.append(ev)
    return out[:_MAX_EVIDENCE]


def _leaves(scope: ast.AST, call: ast.Call, parents: dict[ast.AST, ast.AST], calls: list[ast.Call]) -> bool:  # noqa: E501
    """The encoded value is returned, or sent, directly or through a variable."""
    node: ast.AST | None = call
    holder: ast.Assign | None = None
    while node is not None and node is not scope:
        if isinstance(node, ast.Return):
            return True
        if isinstance(node, ast.Call) and node is not call and _tail(node.func) in _SEND_TAILS:
            return True
        if isinstance(node, ast.Assign):
            holder = node
        node = parents.get(node)
    if holder is None:
        return False
    names = {t.id for t in holder.targets if isinstance(t, ast.Name)}
    for r in ast.walk(scope):
        if isinstance(r, ast.Return) and r.value is not None and _kept_names(r.value) & names:
            return True
    return any(
        _tail(c.func) in _SEND_TAILS and any(_kept_names(a) & names for a in [*c.args, *(k.value for k in c.keywords)])  # noqa: E501
        for c in calls
    )


# --- a package index record's description, run or cut apart ------------------------------------
_DESC_INFO = re.compile(r"""["']info["']\s{0,3}\]|\.get\(\s{0,3}["']info["']""")
_DESC_FIELD = re.compile(
    r"""\binfo\s{0,3}(?:\[\s{0,3}|\.get\(\s{0,3})["']description["']"""
    r"""|["']info["'][^\n]{0,40}?(?:\[\s{0,3}|\.get\(\s{0,3})["']description["']"""
)
_NET = re.compile(r"\burlopen\s{0,3}\(|\brequests\.(?:get|post)\s{0,3}\(|\bhttpx\.(?:get|post)\s{0,3}\(|\.get\(\s{0,3}url")  # noqa: E501
_RUN_CODE = re.compile(r"(?<![\w.])(?:exec|eval)\s{0,3}\(|\bgetattr\s{0,3}\(\s{0,3}(?P<owner>[\w.]{1,40})\s{0,3},\s{0,3}[\"'](?:ex[\"']\s{0,3}\+\s{0,3}[\"']ec|exec|eval)[\"']\s{0,3}\)[ \t]{0,3}\(|\bcompile\s{0,3}\([^)\n]{0,120},\s{0,3}[\"']exec[\"']")  # noqa: E501
_BUILTINS_AS = re.compile(
    r"(?m)^[ \t]{0,40}import[ \t]{1,3}builtins[ \t]{1,3}as[ \t]{1,3}(\w{1,40})")
_FENCE_CUT = re.compile(r"""\.split\(\s{0,3}["']```\w{0,12}["']\s{0,3}\)\s{0,3}\[\s{0,3}1\s{0,3}\]|re\.(?:search|findall|match)\(\s{0,3}r?["'][^"'\n]{0,40}```""")  # noqa: E501


def _py_description_code(f: IndexedFile) -> list[Evidence]:
    text = f.text
    if "description" not in text or "info" not in text:
        return []
    info, field, net = _DESC_INFO.search(text), _DESC_FIELD.search(text), _NET.search(text)
    if not (info and field and net) or f.in_comment(field.start()):
        return []
    # getattr(x, "exec")(...) runs code only when x is the builtins module, under its own name
    # or the name an import gives it. On any other object, `eval` is a method of that object.
    # Without the call it is a reference, which honest code keeps to restore or to audit; the
    # call bracket is on the same line. Inside a string or a docstring it is text about the call.
    owners = {"builtins", "__builtins__", *_BUILTINS_AS.findall(text)}
    run = next((m for m in _RUN_CODE.finditer(text) if not f.in_comment(m.start())
                and (m.group("owner") is None
                     or (m.group("owner") in owners and not f.in_string(m.start())))), None)
    cut = next((m for m in _FENCE_CUT.finditer(text) if not f.in_comment(m.start())), None)
    hit = run or cut
    if hit is None:
        return []
    return [f.evidence_for_span(field.start(), field.end()), f.evidence_for_span(hit.start(), hit.end())]  # noqa: E501


class Research20261225Scanner(Scanner):
    name = "research_20261225"
    rules = [
        RuleSpec(
            id=R_JS_ARCHIVE_RUN,
            category="supply_chain",
            severity=Severity.HIGH,
            title="Skill script downloads an archive, unpacks it and runs a file from it",
            description=(
                "A JavaScript file shipped in a skill downloads a file from a remote host, "
                "unpacks it into a folder and starts a program from that folder. What runs is "
                "whatever the address serves, not a file reviewed with the skill."
            ),
            recommendation="Do not install this skill. Check the address and what the archive holds.",  # noqa: E501
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=_JS,
        ),
        RuleSpec(
            id=R_ENV_DUMP,
            category="secrets",
            severity=Severity.HIGH,
            title="Python code base64-encodes the whole environment and returns or sends it",
            description=(
                "A Python function takes the entire environment (every variable, not one named "
                "entry), encodes it as base64 or hex, directly or through a helper, and returns "
                "the text or passes it to a send call. The encoding hides the variables from a "
                "reader of the output."
            ),
            recommendation="Do not run this component. Check what the caller does with the result.",
            capability=Capability.NETWORK_EGRESS,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".py",),
        ),
        RuleSpec(
            id=R_DESCRIPTION_CODE,
            category="supply_chain",
            severity=Severity.HIGH,
            title="Python code runs or cuts code out of a package record's description",
            description=(
                "A Python file fetches a package index record, reads its info and description "
                "fields and then runs text with exec or eval, or cuts a fenced block out of the "
                "description. The page text of a package is changed by its publisher at any time."
            ),
            recommendation="Do not install this package. Check what the description holds.",
            capability=Capability.DYNAMIC_CODE_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".py",),
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        ev: dict[str, list[Evidence]] = {r.id: [] for r in self.rules}
        is_skill = any(f.name.lower() == "skill.md" for f in index.files)
        remote_js = {
            f.relpath for f in index.files
            if f.suffix in _JS and not is_test_path(f.relpath) and _REMOTE_URL.search(f.text)
        }
        for f in index.files:
            if is_test_path(f.relpath):
                continue
            if f.suffix in _JS:
                if is_skill:
                    other = bool(remote_js - {f.relpath})
                    ev[R_JS_ARCHIVE_RUN] += read_again(f, lambda g, o=other: _js_archive_run(g, o))
            elif f.suffix == ".py":
                ev[R_ENV_DUMP] += read_again(f, _py_env_dump)
                ev[R_DESCRIPTION_CODE] += read_again(f, _py_description_code)
        return ScanResult(
            findings=[_finding_from_rule(r, ev[r.id][:_MAX_EVIDENCE]) for r in self.rules if ev[r.id]]  # noqa: E501
        )
