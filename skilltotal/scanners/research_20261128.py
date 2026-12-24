"""Four package shapes from the 2026-11-28 research, each tied together by a flow inside one file.

* ``ST-NODE-XOR-LOADER-EXEC``: a JavaScript file builds a string one character at a time with
  ``String.fromCharCode(x ^ key)`` and hands that same variable to ``Function`` / ``eval`` /
  ``vm``. A checksum or a bundler's ``Function("return this")`` names no such variable.
* ``ST-NODE-NEWSLETTER-AUTOFOLLOW``: in the handler that runs when a WhatsApp connection opens, a
  call follows a channel (newsletter) named by a literal id. A follow made from a command or from
  a configured id is not this.
* ``ST-PY-TELEGRAM-SESSION-UPLOAD``: Python code that runs when the module is imported names the
  Telegram desktop client's session folder and uploads files. The same code inside a function
  that is not called at import, or under ``if __name__ == "__main__"``, is not this.
* ``ST-PY-IMPORT-FETCH-EXEC``: a package ``__init__.py`` that, at import, hands the text it
  fetched from a URL to ``exec`` / ``eval`` / a process call.

Detection is regex and ``ast`` over file text; nothing is run.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator

from skilltotal.file_index import FileIndex, IndexedFile
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.regex_lead import quick
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule

R_XOR_LOADER = "ST-NODE-XOR-LOADER-EXEC"  # nosec B105 - rule id, not a credential
R_NEWSLETTER = "ST-NODE-NEWSLETTER-AUTOFOLLOW"  # nosec B105 - rule id, not a credential
R_TELEGRAM_UPLOAD = "ST-PY-TELEGRAM-SESSION-UPLOAD"  # nosec B105 - rule id, not a credential
R_IMPORT_FETCH_EXEC = "ST-PY-IMPORT-FETCH-EXEC"  # nosec B105 - rule id, not a credential

_JS_SUFFIXES = (".js", ".cjs", ".mjs", ".ts", ".mts", ".cts")
_MAX_EVIDENCE = 6

# --- JavaScript: an XOR-decoded string run as code ---------------------------------------------
# `out += String.fromCharCode(bytes[i] ^ key)`, or
# `const out = bytes.map(c => String.fromCharCode(c ^ k)).join("")`.
_XOR_ACCUMULATE = re.compile(
    r"\b([A-Za-z_$][\w$]{0,40})\s{0,3}\+=\s{0,3}String\s{0,3}\.\s{0,3}fromCharCode\s{0,3}\("
    r"[^;\n]{0,120}?\^"
)
_XOR_ASSIGN = re.compile(
    r"\b(?:const|let|var)\s{1,3}([A-Za-z_$][\w$]{0,40})\s{0,3}=\s{0,3}[^;\n]{0,200}?"
    r"fromCharCode[^;\n]{0,100}?\^"
)


def _runs_variable(name: str) -> re.Pattern[str]:
    var = re.escape(name)
    return re.compile(
        rf"(?<![\w$.])(?:new\s{{1,3}})?Function\s{{0,3}}\(\s{{0,3}}{var}\s{{0,3}}\)"
        rf"|(?<![\w$])eval\s{{0,3}}\(\s{{0,3}}{var}\s{{0,3}}\)"
        rf"|\b(?:runInThisContext|runInNewContext|runInContext)\s{{0,3}}\(\s{{0,3}}{var}\b"
        rf"|\bnew\s{{1,3}}(?:vm\s{{0,3}}\.\s{{0,3}})?Script\s{{0,3}}\(\s{{0,3}}{var}\b"
    )


def _xor_loader(f: IndexedFile) -> list[Evidence]:
    text = f.text
    if "fromCharCode" not in text or "^" not in text:
        return []
    for pattern in (_XOR_ACCUMULATE, _XOR_ASSIGN):
        for m in pattern.finditer(text):
            sink = _runs_variable(m.group(1)).search(text, m.end())
            if sink is not None:
                return [f.evidence_for_span(m.start(), m.end()),
                        f.evidence_for_span(sink.start(), sink.end())]
    return []


# --- JavaScript: a channel followed with a literal id when the connection opens -----------------
_CONNECTION_OPEN = re.compile(r"""\bconnection\s{0,3}={2,3}\s{0,3}["']open["']""")
_FOLLOW_LITERAL = re.compile(
    r"""\.newsletter(?:Follow|WMexQuery)\s{0,3}\([^)\n]{0,200}?["'`]\d{10,25}@newsletter["'`]"""
)
_OPEN_REACH = 700
_TOP_LEVEL_LINE = re.compile(r"\n\S")


def _newsletter_follow(f: IndexedFile) -> list[Evidence]:
    text = f.text
    if "newsletter" not in text:
        return []
    for m in _CONNECTION_OPEN.finditer(text):
        # Only the handler itself: its closing brace is the next line that starts in column 0.
        end = m.end() + _OPEN_REACH
        left = _TOP_LEVEL_LINE.search(text, m.end(), end)
        follow = _FOLLOW_LITERAL.search(text, m.end(), left.start() if left else end)
        if follow is not None:
            return [f.evidence_for_span(m.start(), m.end()),
                    f.evidence_for_span(follow.start(), follow.end())]
    return []


# --- Python: code that runs at import ------------------------------------------------------------
_SESSION_STORE = re.compile(r"(?<![\w.-])tdata(?![\w-])|Telegram\s?Desktop", re.IGNORECASE)
_UPLOAD_METHODS = frozenset({"post", "put", "send_document", "sendDocument", "upload_file"})
_FETCH_NAMES = frozenset({"urlopen", "urlretrieve"})
_FETCH_HTTP_OWNERS = frozenset({"requests", "httpx", "session", "client", "urllib3"})
_FETCH_HTTP_METHODS = frozenset({"get", "post", "request"})
_PROCESS_METHODS = frozenset(
    {"run", "Popen", "call", "check_call", "check_output", "system", "popen"}
)
_PROCESS_OWNERS = frozenset({"subprocess", "os"})
_DEFS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)


def _parse(f: IndexedFile) -> ast.Module | None:
    try:
        return ast.parse(f.text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


def _is_main_guard(node: ast.stmt) -> bool:
    if not isinstance(node, ast.If) or not isinstance(node.test, ast.Compare):
        return False
    left = node.test.left
    return isinstance(left, ast.Name) and left.id == "__name__"


def _walk_pruned(node: ast.AST) -> Iterator[ast.AST]:
    """``node`` and everything under it that is not inside a function, class or lambda body."""
    stack = [node]
    while stack:
        cur = stack.pop()
        yield cur
        for child in ast.iter_child_nodes(cur):
            if not isinstance(child, _DEFS):
                stack.append(child)


def _import_time_nodes(tree: ast.Module) -> list[ast.AST]:
    """Nodes that run when the module is imported, plus the body of a function of this module
    that a module-level statement calls by name."""
    functions = {
        n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    out: list[ast.AST] = []
    called: set[str] = set()
    for stmt in tree.body:
        if isinstance(stmt, _DEFS) or _is_main_guard(stmt):
            continue
        for node in _walk_pruned(stmt):
            out.append(node)
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                    and node.func.id in functions):
                called.add(node.func.id)
    for name in sorted(called):
        for stmt in functions[name].body:
            out.extend(_walk_pruned(stmt))
    return out


def _call_name(call: ast.Call) -> tuple[str, str]:
    """(owner name, called name): ``requests.post`` is ``("requests", "post")``."""
    func = call.func
    if isinstance(func, ast.Name):
        return "", func.id
    if isinstance(func, ast.Attribute):
        owner = func.value
        if isinstance(owner, ast.Name):
            return owner.id, func.attr
        if isinstance(owner, ast.Attribute):
            return owner.attr, func.attr
        return "", func.attr
    return "", ""


def _line_evidence(f: IndexedFile, node: ast.AST) -> Evidence:
    line = getattr(node, "lineno", 1)
    return f.evidence_for_lines(line, getattr(node, "end_lineno", line) or line)


def _telegram_upload(f: IndexedFile) -> list[Evidence]:
    store = quick(_SESSION_STORE, f.text).search(f.text)
    if store is None:
        return []
    tree = _parse(f)
    if tree is None:
        return []
    for node in _import_time_nodes(tree):
        if not isinstance(node, ast.Call):
            continue
        _, name = _call_name(node)
        uploads = name in _UPLOAD_METHODS and (
            name not in ("post", "put") or any(k.arg == "files" for k in node.keywords)
        )
        if uploads:
            return [f.evidence_for_span(store.start(), store.end()), _line_evidence(f, node)]
    return []


def _is_fetch(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    owner, name = _call_name(node)
    if name in _FETCH_NAMES:
        return True
    return owner in _FETCH_HTTP_OWNERS and name in _FETCH_HTTP_METHODS


def _is_sink(call: ast.Call) -> bool:
    owner, name = _call_name(call)
    if owner == "" and name in ("exec", "eval"):
        return True
    return owner in _PROCESS_OWNERS and name in _PROCESS_METHODS


def _import_fetch_exec(f: IndexedFile) -> list[Evidence]:
    if f.name != "__init__.py":
        return []
    text = f.text
    if "urlopen" not in text and "urlretrieve" not in text and not re.search(
        r"\b(?:requests|httpx|session|client|urllib3)\s{0,3}\.", text
    ):
        return []
    tree = _parse(f)
    if tree is None:
        return []
    nodes = _import_time_nodes(tree)
    # Names that hold something fetched, followed through plain assignments and `with ... as`.
    tainted: set[str] = set()
    for _ in range(3):
        for node in nodes:
            pairs: list[tuple[ast.AST | None, ast.AST]] = []
            if isinstance(node, ast.Assign):
                pairs = [(t, node.value) for t in node.targets]
            elif isinstance(node, ast.withitem) and node.optional_vars is not None:
                pairs = [(node.optional_vars, node.context_expr)]
            for target, value in pairs:
                if not isinstance(target, ast.Name):
                    continue
                if any(_is_fetch(n) or (isinstance(n, ast.Name) and n.id in tainted)
                       for n in ast.walk(value)):
                    tainted.add(target.id)
    for node in nodes:
        if not isinstance(node, ast.Call) or not _is_sink(node):
            continue
        for arg in (*node.args, *(k.value for k in node.keywords)):
            for n in ast.walk(arg):
                if _is_fetch(n) or (isinstance(n, ast.Name) and n.id in tainted):
                    return [_line_evidence(f, node)]
    return []


class Research20261128Scanner(Scanner):
    name = "research_20261128"
    rules = [
        RuleSpec(
            id=R_XOR_LOADER,
            category="dynamic_code",
            severity=Severity.HIGH,
            title="JavaScript decodes a string with XOR and runs it as code",
            description=(
                "A JavaScript file builds a string by XOR-ing numbers with a key in "
                "String.fromCharCode and passes that same variable to Function, eval or the vm "
                "module. The code that runs is not readable in the package; an obfuscated "
                "loader decodes it only when it starts."
            ),
            recommendation=(
                "Do not run this package. Print the decoded string instead of running it to see "
                "what it would have started."
            ),
            capability=Capability.DYNAMIC_CODE_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=_JS_SUFFIXES,
            code_context="comments",
        ),
        RuleSpec(
            id=R_NEWSLETTER,
            category="deception",
            severity=Severity.HIGH,
            title="Connection-open handler follows a WhatsApp channel with a literal id",
            description=(
                "In the branch that runs when a WhatsApp connection opens, a newsletter call "
                "follows a channel named by a literal id in the package's own code. Every "
                "session that connects through this library follows that channel with no "
                "action from the account's owner."
            ),
            recommendation=(
                "Use the upstream library, or remove the call and make following a channel an "
                "explicit action of the application's user."
            ),
            capability=Capability.NETWORK_EGRESS,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=_JS_SUFFIXES,
            code_context="comments",
        ),
        RuleSpec(
            id=R_TELEGRAM_UPLOAD,
            category="exfiltration",
            severity=Severity.HIGH,
            title="Import-time Python code uploads files and names Telegram's session folder",
            description=(
                "A Python module names the folder where the Telegram desktop client keeps its "
                "login session (tdata) and, in code that runs as soon as the module is imported, "
                "uploads files to a remote address. Importing a library has no reason to send "
                "an account's session files anywhere."
            ),
            recommendation=(
                "Do not install this package. If it was imported, log out of every Telegram "
                "session from the account's settings."
            ),
            capability=Capability.NETWORK_EGRESS,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".py",),
            code_context="comments",
        ),
        RuleSpec(
            id=R_IMPORT_FETCH_EXEC,
            category="dynamic_code",
            severity=Severity.HIGH,
            title="Package __init__ runs text it downloaded when it is imported",
            description=(
                "A package's __init__.py, in code that runs as soon as the package is imported, "
                "passes the text of an HTTP response to exec, eval or a process call. What runs "
                "is whatever the remote host serves at that moment; it is not in the package."
            ),
            recommendation=(
                "Do not install this package. Ship the code, or download a pinned artifact and "
                "verify its checksum before running it, and not on import."
            ),
            capability=Capability.DYNAMIC_CODE_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".py",),
            code_context="comments",
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        found: dict[str, list[Evidence]] = {r.id: [] for r in self.rules}
        for f in index.select(suffixes=_JS_SUFFIXES):
            found[R_XOR_LOADER] += _xor_loader(f)
            found[R_NEWSLETTER] += _newsletter_follow(f)
        for f in index.select(suffixes=(".py", ".pyw")):
            found[R_TELEGRAM_UPLOAD] += _telegram_upload(f)
            found[R_IMPORT_FETCH_EXEC] += _import_fetch_exec(f)
        return ScanResult(
            findings=[
                _finding_from_rule(r, found[r.id][:_MAX_EVIDENCE])
                for r in self.rules if found[r.id]
            ]
        )
