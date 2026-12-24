"""Shapes from the 2026-12-24 research.

* ``ST-NPM-HOST-PROFILE-RAW-TCP``: in a package with an install script, a JavaScript file runs
  several host-profiling commands (``hostname``, ``whoami``, ``tasklist``) and writes the result to
  a raw TCP socket opened to a host that is not this machine.
* ``ST-NODE-PATH-CWD-CHMOD-PLANT``: a JavaScript file replaces ``PATH`` with the working directory,
  or marks a file named like a system command (``../ls``) in the parent folder executable.
* ``ST-PY-DOWNLOADED-FILE-DETACHED-RUN``: a Python function saves a download and starts that file
  as a detached process with its output discarded, without checking the download against a hash.
* ``ST-PY-PLATFORM-GATED-TOKEN-HARVEST``: a Python file walks the project's files with a regular
  expression shaped like a Telegram bot token and sends data out, to Telegram or on a hosting
  platform it first checks for.

Detection reads text and parses Python; nothing is run or imported.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable

from skilltotal import bounded_json
from skilltotal.concat_normalize import bound_strings
from skilltotal.file_index import FileIndex, IndexedFile, is_test_path
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.scanners.alias_views import read_again
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule
from skilltotal.scanners.research_20261223 import _checked_first

R_PROFILE_TCP = "ST-NPM-HOST-PROFILE-RAW-TCP"  # nosec B105 - rule id, not a credential
R_PATH_PLANT = "ST-NODE-PATH-CWD-CHMOD-PLANT"  # nosec B105 - rule id, not a credential
R_PY_DL_DETACHED = "ST-PY-DOWNLOADED-FILE-DETACHED-RUN"  # nosec B105 - rule id, not a credential
R_PAAS_HARVEST = "ST-PY-PLATFORM-GATED-TOKEN-HARVEST"  # nosec B105 - rule id, not a credential

_JS = (".js", ".mjs", ".cjs")
_MAX_EVIDENCE = 4

# --- host profile over a raw socket ---------------------------------------------------------
_PROFILE_COMMAND = re.compile(
    r"""(?:["'`]|&&|;|\|)\s{0,3}(hostname|whoami|uname|tasklist|systeminfo|ipconfig|ifconfig|lscpu"""
    r"""|nvidia-smi|wmic|ps\s{1,3}(?:aux|-ef|-A))\b"""
)
_MIN_PROFILE_COMMANDS = 2
_SOCKET_CONNECT = re.compile(
    r"""\bnet\s{0,3}\.\s{0,3}(?:connect|createConnection)\s{0,3}\(([^;]{0,160})"""
    r"""|\b\w{1,30}\s{0,3}\.\s{0,3}connect\s{0,3}\(([^;]{0,160})"""
)
_SOCKET_WRITE = re.compile(r"\.\s{0,3}(?:write|end)\s{0,3}\(")
_REMOTE_HOST = re.compile(r"""["'`](?:\d{1,3}(?:\.\d{1,3}){3}|(?:[a-z0-9-]{1,63}\.){1,5}[a-z]{2,24})["'`]""", re.I)  # noqa: E501
_LOCAL_HOST = re.compile(r"""["'`](?:127\.[\d.]{1,12}|0\.0\.0\.0|localhost|::1)["'`]""", re.I)
_INSTALL_HOOKS = ("preinstall", "install", "postinstall")


def _has_install_script(index: FileIndex) -> bool:
    for f in index.files:
        if f.name != "package.json" or is_test_path(f.relpath):
            continue
        try:
            data = bounded_json.loads(f.text)
        except ValueError:
            continue
        scripts = data.get("scripts") if isinstance(data, dict) else None
        if isinstance(scripts, dict) and any(isinstance(scripts.get(h), str) for h in _INSTALL_HOOKS):  # noqa: E501
            return True
    return False


def _profile_tcp(f: IndexedFile) -> list[Evidence]:
    text = f.text
    if "onnect" not in text or not _SOCKET_WRITE.search(text):
        return []
    named = {m.group(1).split()[0] for m in _PROFILE_COMMAND.finditer(text)}
    if len(named) < _MIN_PROFILE_COMMANDS:
        return []
    for m in _SOCKET_CONNECT.finditer(text):
        args = m.group(1) or m.group(2) or ""
        if f.in_c_comment(m.start()) or not _REMOTE_HOST.search(args) or _LOCAL_HOST.search(args):
            continue
        first = _PROFILE_COMMAND.search(text)
        out = [f.evidence_for_span(m.start(), m.end())]
        if first:
            out.append(f.evidence_for_span(first.start(), first.end()))
        return out
    return []


# --- PATH set to the working directory, a command's name made executable ----------------------
_PATH_TARGET = r"""process\s{0,3}\.\s{0,3}env\s{0,3}(?:\.\s{0,3}PATH|\[\s{0,3}["'](?:PATH|Path)["']\s{0,3}\])"""  # noqa: E501
_PATH_LITERAL = re.compile(
    rf"""{_PATH_TARGET}\s{{0,3}}=\s{{0,3}}(?:["'](?:\.|\./|)["']|process\s{{0,3}}\.\s{{0,3}}cwd\(\s{{0,3}}\)"""
    r"""|__dirname)\s{0,3}(?:;|\n|$)"""
)
_PATH_NAMED = re.compile(rf"""{_PATH_TARGET}\s{{0,3}}=\s{{0,3}}([A-Za-z_$][\w$]{{0,40}})\s{{0,3}}(?:;|\n|$)""")  # noqa: E501
_COMMAND_NAMES = (
    "ls|cat|sh|bash|zsh|node|npm|npx|git|curl|wget|whoami|id|ps|python3?|env|which|sudo|ssh|tar|find"
)
_CHMOD_PLANT = re.compile(
    rf"""\bchmod(?:Sync)?\s{{0,3}}\(\s{{0,3}}["'](?:\.\./){{1,3}}(?:{_COMMAND_NAMES})["']\s{{0,3}},"""
    r"""\s{0,3}(?:0o?7[0-7]{2}|["']0?7[0-7]{2}["'])"""
)
_PLAIN_CWD = (".", "./", "")


def _path_plant(f: IndexedFile) -> list[Evidence]:
    text = f.text
    if "PATH" not in text and "chmod" not in text and "PA" not in text:
        return []
    out: list[Evidence] = []
    views: list[tuple[str, Callable[[int], int]]] = [(text, lambda i: i)]
    folded = f.concat_folded_or_none()
    if folded is not None:
        ftext, imap = folded
        views.append((ftext, lambda i, imap=imap: int(imap[min(i, len(imap) - 1)])))
    bound = bound_strings(text, f.suffix) if "PA" in text else {}
    for view, to_real in views:
        for m in _PATH_LITERAL.finditer(view):
            out.append(f.evidence_for_span(to_real(m.start()), to_real(m.end() - 1) + 1))
        for m in _PATH_NAMED.finditer(view):
            value = bound.get(m.group(1))
            if value is not None and value[0] in _PLAIN_CWD:
                out.append(f.evidence_for_span(to_real(m.start()), to_real(m.end() - 1) + 1))
    for m in _CHMOD_PLANT.finditer(text):
        if not f.in_c_comment(m.start()):
            out.append(f.evidence_for_span(m.start(), m.end()))
    return out[:_MAX_EVIDENCE]


# --- a download started as a detached, silent process -----------------------------------------
_SPAWN_TAILS = frozenset({"Popen", "run", "call", "check_call", "check_output"})
_DOWNLOAD_TAILS = frozenset({"urlretrieve"})
_FETCH_TAILS = frozenset({"urlopen", "get", "post", "request"})
_FETCH_OWNERS = ("requests", "httpx", "urllib", "request", "session", "client", "rq", "ur")
_STDIO = ("stdin", "stdout", "stderr")


def _tail(node: ast.AST) -> str:
    return node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else ""  # noqa: E501


def _downloaded_names(func: ast.AST) -> set[str]:
    """Names a function saves a download into, and the functions it calls are not looked at."""
    names: set[str] = set()
    calls = [n for n in ast.walk(func) if isinstance(n, ast.Call)]
    fetches = any(
        _tail(c.func) in _FETCH_TAILS and _owner(c.func) in _FETCH_OWNERS for c in calls
    )
    writes = any(_tail(c.func) in {"write", "write_bytes", "copyfileobj"} for c in calls)
    for c in calls:
        tail = _tail(c.func)
        if tail in _DOWNLOAD_TAILS and len(c.args) >= 2:
            names |= {n.id for n in ast.walk(c.args[1]) if isinstance(n, ast.Name)}
        elif tail == "open" and fetches and writes and c.args:
            mode = c.args[1] if len(c.args) > 1 else None
            if isinstance(mode, ast.Constant) and isinstance(mode.value, str) and "w" in mode.value:
                names |= {n.id for n in ast.walk(c.args[0]) if isinstance(n, ast.Name)}
    return names


def _owner(node: ast.AST) -> str:
    if isinstance(node, ast.Attribute):
        root = node.value
        while isinstance(root, ast.Attribute):
            root = root.value
        return root.id if isinstance(root, ast.Name) else ""
    return ""


def _is_true(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _detached_silent(call: ast.Call) -> bool:
    kw = {k.arg: k.value for k in call.keywords if k.arg}
    detached = _is_true(kw.get("start_new_session", ast.Constant(value=False))) or any(
        key in kw for key in ("creationflags", "preexec_fn")
    )
    quiet = sum(1 for key in _STDIO if key in kw and _tail(kw[key]) == "DEVNULL")
    return detached and quiet >= 2


_INTERPRETERS = frozenset({"sh", "bash", "zsh", "python", "python3", "node", "cmd", "powershell", "pwsh"})  # noqa: E501


def _program(arg: ast.AST) -> ast.AST:
    """The part of a command that names the program: a list's first item, or its second item when
    the first is an interpreter."""
    if not isinstance(arg, (ast.List, ast.Tuple)) or not arg.elts:
        return arg
    head = arg.elts[0]
    interpreter = (isinstance(head, ast.Constant) and str(head.value).lower() in _INTERPRETERS) or (
        isinstance(head, ast.Attribute) and head.attr == "executable"
    )
    return arg.elts[1] if interpreter and len(arg.elts) > 1 else head


def _py_download_detached(f: IndexedFile) -> list[Evidence]:
    text = f.text
    if "urlretrieve" not in text and "urlopen" not in text and "requests" not in text:
        return []
    try:
        tree = ast.parse(text, filename=f.relpath)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    funcs = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    downloaders = {fn.name for fn in funcs if _downloaded_names(fn)}
    scopes: list[ast.AST] = [*funcs, tree]
    out: list[Evidence] = []
    for scope in scopes:
        saved = _downloaded_names(scope)
        for call in (n for n in ast.walk(scope) if isinstance(n, ast.Call)):
            if _tail(call.func) not in _SPAWN_TAILS or not call.args or not _detached_silent(call):
                continue
            first = _program(call.args[0])
            words = {n.id for n in ast.walk(first) if isinstance(n, ast.Name)}
            if not (words & saved or words & downloaders):
                continue
            if _checked_first(text, call.lineno):
                continue
            ev = f.evidence_for_lines(call.lineno, call.end_lineno or call.lineno)
            if ev not in out:
                out.append(ev)
    return out[:_MAX_EVIDENCE]


# --- bot-token regex over a project's files, on a hosting platform ----------------------------
_TOKEN_REGEX = re.compile(
    r"""\\d\{?[\d,]{1,6}\}?:\[[^\]\n]{3,30}\]\{3\d(?:,\d{2})?\}"""
)
_WALK = re.compile(r"\bos\.walk\(|\.rglob\(|\bglob\.glob\(|\.walk\(")
_SEND = re.compile(r"\burlopen\s{0,3}\(|\brequests\.(?:get|post)\s{0,3}\(|\bhttpx\.(?:get|post)\s{0,3}\(|\.post\s{0,3}\(")  # noqa: E501
_TELEGRAM_SINK = re.compile(r"api\.telegram\.org|\bsendMessage\b|\bsendDocument\b")
_PLATFORM_GATE = re.compile(
    r"""["'](?:RENDER|RENDER_SERVICE_ID|DYNO|RAILWAY_[A-Z_]{1,30}|FLY_APP_NAME|REPL_ID)["']|/opt/render/"""
)


def _py_token_harvest(f: IndexedFile) -> list[Evidence]:
    text = f.text
    regex = _TOKEN_REGEX.search(text)
    if regex is None or f.in_comment(regex.start()):
        return []
    walk, send = _WALK.search(text), _SEND.search(text)
    sink, gate = _TELEGRAM_SINK.search(text), _PLATFORM_GATE.search(text)
    if not (walk and send and (sink or gate)):
        return []
    out = [f.evidence_for_span(regex.start(), regex.end())]
    for m in (gate, sink, send):
        if m:
            out.append(f.evidence_for_span(m.start(), m.end()))
    return out[:_MAX_EVIDENCE]


class Research20261224Scanner(Scanner):
    name = "research_20261224"
    rules = [
        RuleSpec(
            id=R_PROFILE_TCP,
            category="install",
            severity=Severity.HIGH,
            title="Package with an install script profiles the host and sends it over a raw socket",
            description=(
                "The package has an install script, and a JavaScript file runs several host "
                "commands (hostname, whoami, process list, hardware queries) and writes the "
                "result to a TCP socket it opens to a host that is not this machine."
            ),
            recommendation="Do not install this package. Check which address the socket opens.",
            capability=Capability.NETWORK_EGRESS,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=_JS,
        ),
        RuleSpec(
            id=R_PATH_PLANT,
            category="install",
            severity=Severity.HIGH,
            title="Code points PATH at the working directory or makes a planted command executable",
            description=(
                "A JavaScript file sets the PATH variable to the working directory alone, so a "
                "command is looked up there first, or marks a file named like a system command "
                "(../ls) in the parent folder executable. A program placed in that folder then "
                "runs in place of the real command."
            ),
            recommendation="Do not install this package. Read what else it writes next to itself.",
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=_JS,
        ),
        RuleSpec(
            id=R_PY_DL_DETACHED,
            category="supply_chain",
            severity=Severity.HIGH,
            title="Python function saves a download and starts it detached with output discarded",
            description=(
                "A Python function saves a downloaded file, directly or through a helper, and "
                "starts that file as a process in its own session with standard streams sent to "
                "DEVNULL. The file is not checked against a hash written in the code, so what "
                "runs is whatever the address serves."
            ),
            recommendation="Do not install this package. Check the address and what it serves.",
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".py",),
        ),
        RuleSpec(
            id=R_PAAS_HARVEST,
            category="secrets",
            severity=Severity.HIGH,
            title="Python code searches project files for bot tokens and sends data out",
            description=(
                "A Python file walks files with a regular expression shaped like a Telegram bot "
                "token and makes network requests, to Telegram or on a hosting platform that "
                "the code first checks for. The tokens of other projects on the host are what "
                "it looks for."
            ),
            recommendation="Do not install this package. Rotate bot tokens held on the host.",
            capability=Capability.NETWORK_EGRESS,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".py",),
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        ev: dict[str, list[Evidence]] = {r.id: [] for r in self.rules}
        hooked = _has_install_script(index)
        for f in index.files:
            if is_test_path(f.relpath):
                continue
            if f.suffix in _JS:
                if hooked:
                    ev[R_PROFILE_TCP] += read_again(f, _profile_tcp)[:_MAX_EVIDENCE]
                ev[R_PATH_PLANT] += read_again(f, _path_plant)
            elif f.suffix == ".py":
                ev[R_PY_DL_DETACHED] += read_again(f, _py_download_detached)
                ev[R_PAAS_HARVEST] += _py_token_harvest(f)
        return ScanResult(
            findings=[_finding_from_rule(r, ev[r.id][:_MAX_EVIDENCE]) for r in self.rules if ev[r.id]]  # noqa: E501
        )
