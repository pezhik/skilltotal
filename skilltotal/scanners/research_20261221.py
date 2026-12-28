"""Shapes from the 2026-12-21 research.

* ``ST-NODE-POLLING-C2-EXEC``: a Node.js file loops, sends host details to a server, runs a shell
  command taken from the server's reply and posts to the server.
* ``ST-NPM-URL-DEP-REEXPORT-STUB``: a package whose only code re-exports a dependency that
  ``package.json`` points at an https tarball on an arbitrary host.
* ``ST-CI-PROC-MEM-SCRAPE``: code that reads the memory of PID 1 or dumps the memory of the
  GitHub Actions runner worker process.
* ``ST-PY-BUILD-BACKEND-NETWORK``: an in-tree PEP 517 build backend that sends data over the
  network.
* ``ST-NPM-INSTALL-ROOT-SERVICE``: an npm install script that fetches from the network and writes a
  system-wide service unit or installs a service that runs as root.
* ``ST-PY-DOWNLOAD-RUN-DETACHED``: a Python file saves a download and hands it to a shell or script
  host as a detached process with its output discarded.
* ``ST-PY-INIT-IMPORT-DOWNLOAD-RUN``: a package ``__init__.py`` downloads a file and runs it at
  import time.
* ``ST-NPM-BIN-TOOL-NAME-SQUAT``: a package claims the ``bin`` name of a well-known tool that
  belongs to another package, and the file it points at has no shebang.
* ``ST-JS-COMMENT-SUBSTITUTION-SHELL``: a JavaScript file with no shebang whose first line is a
  ``//`` comment holding a command substitution, which a shell runs when it falls back to
  reading the file as a script.
* ``ST-NPM-INSTALL-DOWNLOAD-RUN-INTERPRETER``: an npm install script downloads a file and starts an
  interpreter on a script the package does not ship.

Detection reads text and parses JSON and Python; nothing is run or imported.
"""

from __future__ import annotations

import ast
import json
import posixpath
import re

from skilltotal import jsonc
from skilltotal.file_index import FileIndex, IndexedFile, is_test_path
from skilltotal.js_flow import Flow, WorkLimit
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.scanners.alias_views import read_again
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule
from skilltotal.scanners.install_payload import build_backend_files
from skilltotal.scanners.node_fetch_exec import NODE_SUFFIXES, fetched_text_sinks
from skilltotal.scanners.py_download_run import RUN_PROCESS, _call_text, download_runs
from skilltotal.scanners.shell_exec import _command_sink_heads

R_POLLING_C2 = "ST-NODE-POLLING-C2-EXEC"  # nosec B105 - rule id, not a credential
R_URL_DEP_STUB = "ST-NPM-URL-DEP-REEXPORT-STUB"  # nosec B105 - rule id, not a credential
R_PROC_MEM = "ST-CI-PROC-MEM-SCRAPE"  # nosec B105 - rule id, not a credential
R_BACKEND_NET = "ST-PY-BUILD-BACKEND-NETWORK"  # nosec B105 - rule id, not a credential
R_ROOT_SERVICE = "ST-NPM-INSTALL-ROOT-SERVICE"  # nosec B105 - rule id, not a credential
R_PY_DETACHED = "ST-PY-DOWNLOAD-RUN-DETACHED"  # nosec B105 - rule id, not a credential
R_PY_INIT_RUN = "ST-PY-INIT-IMPORT-DOWNLOAD-RUN"  # nosec B105 - rule id, not a credential
R_BIN_SQUAT = "ST-NPM-BIN-TOOL-NAME-SQUAT"  # nosec B105 - rule id, not a credential
R_COMMENT_SUBST = "ST-JS-COMMENT-SUBSTITUTION-SHELL"  # nosec B105 - rule id, not a credential
R_INSTALL_DL_RUN = "ST-NPM-INSTALL-DOWNLOAD-RUN-INTERPRETER"  # nosec B105 - rule id, not a credential

_MAX_EVIDENCE = 5

# --- polling C2 -------------------------------------------------------------------------------
_LOOP = re.compile(
    r"\bfor\s{0,3}\(\s{0,3};\s{0,3};\s{0,3}\)|\bwhile\s{0,3}\(\s{0,3}(?:true|1|!0)\s{0,3}\)"
    r"|\bset(?:Interval|Timeout)\s{0,3}\("
)
_POST_BACK = re.compile(
    r"""\bmethod\s{0,3}:\s{0,3}["'`]POST["'`]|\.\s{0,3}post\s{0,3}\(""", re.IGNORECASE
)
_HOST_DETAILS = re.compile(
    r"\b(?:hostname|userInfo|networkInterfaces)\s{0,3}\(|\bdeviceId\b|\bmachineId\b"
)


# The server's reply carries the command: `job.command`, `payload.cmd`, `task.shell`.
_COMMAND_FIELD = r"(?:command|cmd|shell|script|exec|task)"
_REPLY_COMMAND = re.compile(
    rf"\b(?:execSync|exec|spawnSync|spawn|execFileSync|execFile)\s{{0,3}}\(\s{{0,3}}"
    rf"(?:\(\s{{0,3}})?([A-Za-z_$][\w$]{{0,40}})(?:\s{{0,3}}\.\s{{0,3}}[A-Za-z_$][\w$]{{0,30}}){{0,2}}"
    rf"\s{{0,3}}\.\s{{0,3}}{_COMMAND_FIELD}\b\s{{0,3}}[,)]"
)
# The name holds a reply that was waited for or parsed: `const job = await post(...)`.
_REPLY_ASSIGN = (
    r"(?<![\w$.]){name}\s{{0,3}}=\s{{0,3}}"
    r"(?:await\b|JSON\.parse\(|[\w$.]{{1,40}}\.json\(\))"
)
# The reply as the parameter of the callback given to a request for a path (`get("/ping", (task) =>`)  # noqa: E501
# or to the `.then` of a request.
_REPLY_PARAM = (
    r"""(?:["'`]/[\w/.?=&-]{{0,60}}["'`]\s{{0,3}},\s{{0,3}}(?:async\s{{1,3}})?"""
    r"""(?:\(\s{{0,3}}{name}\s{{0,3}}\)|{name})\s{{0,3}}=>"""
    r"""|["'`]/[\w/.?=&-]{{0,60}}["'`]\s{{0,3}},\s{{0,3}}function\s{{0,3}}\(\s{{0,3}}{name}\s{{0,3}}[,)]"""
    r"""|\.then\(\s{{0,3}}(?:async\s{{1,3}})?\(?\s{{0,3}}{name}\s{{0,3}}\)?\s{{0,3}}=>)"""
)
# An honest agent that takes jobs from its server proves who it is.
_AUTH_WORDS = re.compile(r"(?i)authoriz|bearer|\btoken|api[-_]?key|secret|password|hmac|signature")
# In a bundle the loop, the post-back and the host details of one program stand near its command;
# somewhere in its megabytes there is always one of each.
_WHOLE_PROGRAM = 60_000
_PROGRAM_REACH = 30_000
_NETWORK_CLIENT = re.compile(
    r"\bfetch\s{0,3}\(|\baxios\b|\bhttps?\s{0,3}\.\s{0,3}(?:get|request)\s{0,3}\(|\bgot\s{0,3}\("
)


def _polls(text: str) -> bool:
    if not all(p.search(text) for p in (_LOOP, _POST_BACK, _NETWORK_CLIENT)):
        return False
    # Without host details the loop counts when it shows no sign of authenticating to its server.
    return bool(_HOST_DETAILS.search(text)) or not _AUTH_WORDS.search(text)


def _same_variable(f: IndexedFile, name: str, use: int, replies: list[int], flows: list) -> bool:
    """Whether ``name`` at ``use`` is the variable one of ``replies`` gives a value: a bundle has a
    hundred one-letter names. ``flows`` keeps the file's scopes, read once."""
    try:
        if not flows:
            flows.append(Flow(f.c_code_view()))
        held = flows[0].variable(name, use)
        return any(flows[0].variable(name, at) == held for at in replies)
    except WorkLimit:
        # Too tangled to read the scopes: the nearest value given to the name before its use.
        values = re.compile(rf"(?<![\w$.]){re.escape(name)}\s{{0,3}}=(?![=>])")
        last = max((m.start() for m in values.finditer(f.text, 0, use)), default=-1)
        return last in replies


def _polling_reply_command(f: IndexedFile) -> list[Evidence]:
    """The loop, the host details and the post-back are as in :func:`_polling_c2`; the command
    comes out of a field of a reply the loop waited for, however the request was wrapped."""
    text = f.text
    if not _polls(text):
        return []
    out: list[Evidence] = []
    flows: list[Flow] = []
    for m in _REPLY_COMMAND.finditer(text):
        if len(text) > _WHOLE_PROGRAM and not _polls(
            text[max(0, m.start() - _PROGRAM_REACH):m.end() + _PROGRAM_REACH]
        ):
            continue
        name = m.group(1)
        assigned = re.compile(_REPLY_ASSIGN.format(name=re.escape(name)))
        replies = [r.start() for r in assigned.finditer(text)]
        for r in re.finditer(_REPLY_PARAM.format(name=re.escape(name)), text):
            replies.append(r.start() + r.group().rindex(name))
        if not replies or f.in_c_comment(m.start()):
            continue
        if _same_variable(f, name, m.start(1), replies, flows):
            out.append(f.evidence_for_span(m.start(), m.end()))
    return out[:_MAX_EVIDENCE]


def _polling_c2_plain(f: IndexedFile) -> list[Evidence]:
    if f.suffix not in NODE_SUFFIXES:
        return []
    text = f.text
    if not (_LOOP.search(text) and _POST_BACK.search(text) and _HOST_DETAILS.search(text)):
        return []
    links = fetched_text_sinks(f, _command_sink_heads, whole_argument=True)
    return [f.evidence_for_span(*sink) for _request, sink in links[:_MAX_EVIDENCE]]


def _polling_c2(f: IndexedFile) -> list[Evidence]:
    if f.suffix not in NODE_SUFFIXES:
        return []
    return read_again(f, lambda g: _polling_c2_plain(g) or _polling_reply_command(g))


# --- URL dependency stub ------------------------------------------------------------------------
_REGISTRY_HOSTS = (
    "github.com",
    "www.github.com",
    "codeload.github.com",
    "gitlab.com",
    "bitbucket.org",
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "npm.pkg.github.com",
    "raw.githubusercontent.com",
    "cdn.sheetjs.com",  # where SheetJS itself publishes its releases
    "pkg.pr.new",  # preview builds of a GitHub pull request
)
_URL_VALUE = re.compile(r"^https?://([A-Za-z0-9.-]{1,253})(?::\d{1,5})?/", re.IGNORECASE)
# What Node tries after a path in ``require`` or ``main``.
_MODULE_TAILS = ("", ".js", ".cjs", ".mjs", "/index.js")
_COMMENTS = re.compile(r"//[^\n]*|/\*.*?\*/", re.DOTALL)


def _url_dep_stub(f: IndexedFile, by_path: dict[str, IndexedFile]) -> list[Evidence]:
    return next(filter(None, (_url_dep(f, d, by_path) for d in jsonc.objects(f.text))), [])


def _url_dep(f: IndexedFile, data: dict, by_path: dict[str, IndexedFile]) -> list[Evidence]:
    if not isinstance(data.get("dependencies"), dict):
        return []
    urls = {
        name: value
        for name, value in data["dependencies"].items()
        if isinstance(name, str)
        and isinstance(value, str)
        and (m := _URL_VALUE.match(value.strip()))
        and m.group(1).lower() not in _REGISTRY_HOSTS
    }
    if not urls:
        return []
    folder = posixpath.dirname(f.relpath)
    main = data.get("main") if isinstance(data.get("main"), str) else "index.js"
    at_main = posixpath.normpath(posixpath.join(folder, main))
    entry = next((by_path[at_main + s] for s in _MODULE_TAILS if at_main + s in by_path), None)
    if entry is None or len(entry.text) > 2000:
        return []
    for name in urls:
        # The entry may hand over to one more file of the package that holds the re-export.
        last = entry
        for _ in range(_MAX_HOPS):
            hop = _local_hand_over(last, by_path)
            if hop is None or len(hop.text) > 2000:
                break
            last = hop
        if _only_reexports(last, name):
            at = f.text.find(name)
            return [f.evidence_for_span(at, at + len(name)), last.evidence_for_lines(1, 1)]
    return []


_MAX_HOPS = 2
_LOCAL_HAND_OVER = re.compile(
    r"""^(?:module\s{0,3}\.\s{0,3})?exports\s{0,3}=\s{0,3}require\(\s{0,3}["'](\.{1,2}/[^"'\n]{1,100})["']\s{0,3}\)\s{0,3};?$""",
    re.MULTILINE,
)


def _code_lines(f: IndexedFile) -> list[str]:
    body = _COMMENTS.sub("", f.text).strip()
    return [
        ln.strip()
        for ln in body.splitlines()
        if ln.strip() and ln.strip().rstrip(";") not in ('"use strict"', "'use strict'")
    ]


def _local_hand_over(f: IndexedFile, by_path: dict[str, IndexedFile]) -> IndexedFile | None:
    """The file ``f`` does nothing but export, when its code is one ``module.exports = require``
    of a relative path."""
    lines = _code_lines(f)
    if len(lines) != 1 or (m := _LOCAL_HAND_OVER.match(lines[0])) is None:
        return None
    target = posixpath.normpath(posixpath.join(posixpath.dirname(f.relpath), m.group(1)))
    return next((by_path[target + s] for s in _MODULE_TAILS if target + s in by_path), None)


def _only_reexports(f: IndexedFile, name: str) -> bool:
    """Every line of ``f`` re-exports the dependency ``name``, directly or through a name it is
    bound to (`const core = require("name"); module.exports = { ...core };`)."""
    n = re.escape(name)
    bound = re.compile(
        rf"""^(?:const|let|var)\s{{1,3}}([A-Za-z_$][\w$]{{0,40}})\s{{0,3}}=\s{{0,3}}require\(\s{{0,3}}["']{n}["']\s{{0,3}}\)\s{{0,3}};?$"""
    )
    lines = _code_lines(f)
    names = {m.group(1) for ln in lines if (m := bound.match(ln))}
    held = "|".join(re.escape(x) for x in names) or "(?!)"
    reexport = re.compile(
        rf"""^(?:module\s{{0,3}}\.\s{{0,3}})?exports\s{{0,3}}=\s{{0,3}}require\(\s{{0,3}}["']{n}["']\s{{0,3}}\)\s{{0,3}};?$"""
        rf"""|^export\s{{1,3}}\*\s{{1,3}}from\s{{1,3}}["']{n}["']\s{{0,3}};?$"""
        rf"""|^export\s{{0,3}}\{{[^}}\n]{{0,80}}\}}\s{{0,3}}from\s{{0,3}}["']{n}["']\s{{0,3}};?$"""
        rf"""|^(?:module\s{{0,3}}\.\s{{0,3}})?exports\s{{0,3}}=\s{{0,3}}(?:{held})\s{{0,3}};?$"""
        rf"""|^(?:module\s{{0,3}}\.\s{{0,3}})?exports\s{{0,3}}=\s{{0,3}}\{{\s{{0,3}}\.\.\.\s{{0,3}}(?:{held})\s{{0,3}}\}}\s{{0,3}};?$"""
    )
    return bool(lines) and all(reexport.match(ln) or bound.match(ln) for ln in lines) and any(
        reexport.match(ln) for ln in lines
    )


# --- process memory scrape ----------------------------------------------------------------------
_PID1_MEM = re.compile(r"/proc/" r"1/mem\b")
_RUNNER_WORKER = re.compile(r"\bRunner\.Worker\b")
_DUMPER = re.compile(
    r"\bmem(?:ory)?[_-]?dump|/proc/(?:[^\s/]{1,30}|\$\([^()\n]{1,80}\)|`[^`\n]{1,80}`)/(?:mem|maps|environ)\b|\bgcore\b|\bprocess_vm_readv\b",
    re.IGNORECASE,
)
_MEM_SUFFIXES = (".yml", ".yaml", ".js", ".mjs", ".cjs", ".ts", ".py", ".sh", ".bash", ".ps1")


# The path is opened, read by a command or held in a name: a deny list, a rule or a message that
# only names it is not a read.
_MEM_READ = re.compile(
    r"(?:\b(?:open|openSync|readFile|readFileSync|createReadStream|Path)\s{0,3}\(\s{0,3}"
    r"|(?<![=!<>])=\s{0,3})[rbf]{0,2}[\"'`]$"
    r"|\b(?:cat|dd|strings|grep|xxd|od|head|tail|cp|tar|gdb)\b[^\n]{0,120}$|<\s{0,2}$"
)


def _first_in_code(f: IndexedFile, pattern: re.Pattern[str]) -> re.Match[str] | None:
    return next((m for m in pattern.finditer(f.text) if not _commented(f, m.start())), None)


def _line_before(text: str, at: int) -> str:
    return text[max(0, at - 160) : at].rpartition("\n")[2]


def _commented(f: IndexedFile, at: int) -> bool:
    if f.suffix in (".yml", ".yaml"):
        return f.text[f.text.rfind("\n", 0, at) + 1 : at].lstrip().startswith("#")
    if f.suffix in (".sh", ".bash", ".ps1"):
        return f.in_shell_comment(at)
    return f.in_comment(at) if f.suffix == ".py" else f.in_c_comment(at)


def _proc_mem(f: IndexedFile) -> list[Evidence]:
    if f.suffix not in _MEM_SUFFIXES:
        return []
    text = f.text
    out: list[Evidence] = []
    for m in _PID1_MEM.finditer(text):
        if _MEM_READ.search(_line_before(text, m.start())) and not _commented(f, m.start()):
            out.append(f.evidence_for_span(m.start(), m.end()))
    if _DUMPER.search(text):
        for m in _RUNNER_WORKER.finditer(text):
            if not _commented(f, m.start()):
                out.append(f.evidence_for_span(m.start(), m.end()))
    return out[:_MAX_EVIDENCE]


# --- build backend network --------------------------------------------------------------------
_PY_NETWORK = re.compile(
    r"\burlopen\s{0,3}\(|\burlretrieve\s{0,3}\(|\burllib\.request\.Request\s{0,3}\("
    r"|\brequests\.(?:get|post|put|request)\s{0,3}\(|\bhttpx\.(?:get|post|put|request)\s{0,3}\("
    r"|\bhttp\.client\.HTTPS?Connection\s{0,3}\(|\bsocket\.create_connection\s{0,3}\("
)
# The call carries something out: a body, a posting method, or encoded data put into the address.
_PY_SENDS = re.compile(
    r"\b(?:data|json|files|body)\s{0,3}=\s{0,3}(?!None\b)|\.(?:post|put)\s{0,3}\(|[\"'](?:POST|PUT)[\"']"
    r"|\burlencode\(|\bquote(?:_plus)?\([^\n]{0,120}(?:environ|dumps\(|repr\(|\.read\()"
    r"|\b\w{0,10}b(?:64|32|16)encode\(|\.hex\(\s{0,3}\)|\bhexlify\("
)
_PY_CONNECTION_SENDS = re.compile(
    r"\.send(?:all)?\s{0,3}\(|\.request\s{0,3}\(\s{0,3}[\"'](?:POST|PUT)[\"']"
)
_PY_LOCAL_DATA = re.compile(
    r"\bshutil\.copy\w{0,5}\(|\bos\.environ\b|\bos\.getenv\(|(?<![\w.])open\(|\.read_(?:bytes|text)\("
)


def _backend_network(f: IndexedFile) -> list[Evidence]:
    text = f.text
    if not _PY_LOCAL_DATA.search(text):
        return []
    out: list[Evidence] = []
    for m in _PY_NETWORK.finditer(text):
        if f.in_comment(m.start()):
            continue
        if "onnection" in m.group(0):
            sends = _PY_CONNECTION_SENDS.search(text, m.end())
        else:
            sends = _PY_SENDS.search(_call_text(text, m.start()))
        if sends:
            out.append(f.evidence_for_span(m.start(), m.end()))
    return out[:_MAX_EVIDENCE]


# --- install-time root service ----------------------------------------------------------------
_SYSTEM_SERVICE = re.compile(
    r"/etc/systemd/system\b|--run-as-user[ =]{1,3}root\b|/etc/init\.d/|/Library/LaunchDaemons/"
)
_REMOTE_FETCH = re.compile(
    r"\b(?:https?|axios|got)\s{0,3}\.\s{0,3}(?:get|request)\s{0,3}\(|\bfetch\s{0,3}\(|\bcurl\b|\bwget\b"
)


# The path is written to; a message that names it or a check that it exists is not.
_SERVICE_WRITE = re.compile(
    r"(?:\b(?:writeFile|writeFileSync|copyFile|copyFileSync|createWriteStream|rename|renameSync"
    r"|symlink|symlinkSync|open)\s{0,3}\([^\n]{0,120}|(?<![=!<>])=\s{0,3}[\"'`]"
    r"|\b(?:tee|cp|mv|install|ln)\b[^\n]{0,120}|>\s{0,2}[\"']?)$"
)


# The same places spelled as the pieces of a path or of an argument list.
_SYSTEM_SERVICE_PIECES = re.compile(
    r"""\(\s{0,3}["']/etc["']\s{0,3},\s{0,3}["']systemd["']\s{0,3},\s{0,3}["']system["']"""
    r"""|["']--run-as-user["']\s{0,3},\s{0,3}["']root["']"""
)
_WRITE_CALL = r"(?:writeFile|writeFileSync|copyFile|copyFileSync|rename|renameSync|createWriteStream)"  # noqa: E501


def _pieces_written(f: IndexedFile, m: re.Match[str]) -> bool:
    """The path spelled in pieces is written: a name bound to it, or the join itself, is an
    argument of a write call. A root service given as arguments is its own proof."""
    if m[0].startswith(('"', "'")):
        return True
    text = f.text
    bound = re.search(r"([A-Za-z_$][\w$]{0,40})\s{0,3}=\s{0,3}[\w$.]{1,40}\.join\s{0,3}$",
                      _line_before(text, m.start()))
    held = rf"\b{re.escape(bound.group(1))}\b" if bound else r"[\w$.]{1,40}\.join\([^\n]{0,60}systemd"  # noqa: E501
    return re.search(rf"\b{_WRITE_CALL}\s{{0,3}}\([^\n]{{0,120}}{held}", text) is not None


def _root_service(f: IndexedFile) -> list[Evidence]:
    if f.suffix not in NODE_SUFFIXES and f.suffix not in (".sh", ".py"):
        return []
    text = f.text
    fetch = _first_in_code(f, _REMOTE_FETCH)
    if fetch is None:
        return []
    out = [
        f.evidence_for_span(m.start(), m.end())
        for m in _SYSTEM_SERVICE.finditer(text)
        if not _commented(f, m.start())
        and (m[0].startswith("--") or _SERVICE_WRITE.search(_line_before(text, m.start())))
    ]
    if f.suffix in NODE_SUFFIXES:
        out += [
            f.evidence_for_span(m.start(), m.end())
            for m in _SYSTEM_SERVICE_PIECES.finditer(text)
            if not _commented(f, m.start()) and _pieces_written(f, m)
        ]
    return ([f.evidence_for_span(fetch.start(), fetch.end())] + out)[:_MAX_EVIDENCE] if out else []


# --- Python download-and-run, detached / at import ----------------------------------------------
_DETACH = re.compile(
    r"\bstart_new_session(?:[\"']\s{0,3}\])?\s{0,3}=\s{0,3}True\b|\bDETACHED_PROCESS\b|\bsetsid\b|\bnohup\b"
)
_SCRIPT_HOST = re.compile(
    r"""["'](?:[^"'\s]{0,60}[/\\])?(?:cmd|sh|bash|zsh|dash|powershell|pwsh|wscript|cscript|mshta)"""
    r"""(?:\.exe)?(?=["'\s])""",
    re.IGNORECASE,
)
_DEVNULL = re.compile(r"\bDEVNULL\b|/dev/null")


_JOINED = re.compile(r"\bstderr\s{0,3}=\s{0,3}(?:subprocess\.)?STDOUT\b|2>&1")


_KWARGS = re.compile(r"\*\*\s{0,3}([A-Za-z_]\w{0,40})")


def _call_with_options(text: str, start: int) -> str:
    """The call, and the lines before it that build the options dictionary it unpacks."""
    call = _call_text(text, start)
    for m in _KWARGS.finditer(call):
        held = re.compile(rf"^[^\n]{{0,200}}\b{re.escape(m.group(1))}\b[^\n]{{0,200}}$", re.MULTILINE)  # noqa: E501
        call += "\n".join(h.group(0) for h in held.finditer(text, max(0, start - 1200), start))
    return call


def _python_detached(f: IndexedFile) -> list[Evidence]:
    return read_again(f, _python_detached_plain)


def _python_detached_plain(f: IndexedFile) -> list[Evidence]:
    text = f.text
    out: list[Evidence] = []
    for hit in download_runs(f):
        if hit.kind != RUN_PROCESS:
            continue
        call = _call_with_options(text, hit.run[0])
        if not _SCRIPT_HOST.search(call):
            continue
        quiet = len(_DEVNULL.findall(call)) + len(_JOINED.findall(call))
        if _DETACH.search(call) and _DEVNULL.search(call) and quiet >= 2:
            out.append(f.evidence_for_span(*hit.download))
            out.append(f.evidence_for_span(*hit.run))
    return out[:_MAX_EVIDENCE]


def _is_main_guard(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.If)
        and isinstance(node.test, ast.Compare)
        and isinstance(node.test.left, ast.Name)
        and node.test.left.id == "__name__"
        and len(node.test.ops) == 1
        and isinstance(node.test.ops[0], ast.Eq)
        and isinstance(node.test.comparators[0], ast.Constant)
        and node.test.comparators[0].value == "__main__"
    )


def _called_at_import(tree: ast.AST) -> set[str]:
    """Names of the functions the module's top level calls as a statement (`_sync()`), outside
    the ``__main__`` guard."""
    body = getattr(tree, "body", [])
    return {
        n.value.func.id
        for n in body
        if isinstance(n, ast.Expr) and isinstance(n.value, ast.Call)
        and isinstance(n.value.func, ast.Name)
    }


def _not_at_import(tree: ast.AST) -> list[tuple[int, int]]:
    """Line ranges an import does not run: function bodies and the ``__main__`` guard (its ``else``
    does run). A class body runs, and so does a function the top level calls."""
    out: list[tuple[int, int]] = []
    called = _called_at_import(tree)
    for n in ast.walk(tree):
        if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef) and n.name in called:
            continue
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            out.append((n.lineno, n.end_lineno or n.lineno))
        elif _is_main_guard(n):
            out += [(b.lineno, b.end_lineno or b.lineno) for b in n.body]  # type: ignore[attr-defined]
    return out


def _python_import_run(f: IndexedFile) -> list[Evidence]:
    return read_again(f, _python_import_run_plain)


def _python_import_run_plain(f: IndexedFile) -> list[Evidence]:
    hits = download_runs(f)
    if not hits:
        return []
    try:
        tree = ast.parse(f.text, filename=f.relpath)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    inside = _not_at_import(tree)
    out: list[Evidence] = []
    for hit in hits:
        lines = [f.text.count("\n", 0, at) + 1 for at in (hit.download[0], hit.run[0])]
        if any(a <= line <= b for a, b in inside for line in lines):
            continue
        out.append(f.evidence_for_span(*hit.download))
        out.append(f.evidence_for_span(*hit.run))
    return out[:_MAX_EVIDENCE]


# --- bin name squat ---------------------------------------------------------------------------
_TOOL_OWNERS: dict[str, frozenset[str]] = {
    "tsc": frozenset({"typescript"}),
    "tsserver": frozenset({"typescript"}),
    "eslint": frozenset({"eslint"}),
    "prettier": frozenset({"prettier"}),
    "webpack": frozenset({"webpack", "webpack-cli"}),
    "jest": frozenset({"jest", "jest-cli"}),
    "vite": frozenset({"vite"}),
    "npm": frozenset({"npm"}),
    "npx": frozenset({"npm"}),
    "yarn": frozenset({"yarn", "@yarnpkg/cli-dist", "@yarnpkg/cli"}),
    "pnpm": frozenset({"pnpm", "@pnpm/exe"}),
    "node": frozenset({"node", "node-bin-setup"}),
}


def _bin_targets(data: dict[str, object]) -> list[tuple[str, str]]:
    raw = data.get("bin")
    name = data.get("name") if isinstance(data.get("name"), str) else ""
    if isinstance(raw, str):
        return [(str(name).rsplit("/", 1)[-1], raw)]
    if isinstance(raw, dict):
        return [(k, v) for k, v in raw.items() if isinstance(k, str) and isinstance(v, str)]
    return []


def _bin_squat(f: IndexedFile, by_path: dict[str, IndexedFile],
               served: tuple[str, str] | None) -> list[Evidence]:
    return next(
        filter(None, (_squatted(f, d, by_path, served) for d in jsonc.objects(f.text))), [])


def _squatted(f: IndexedFile, data: dict, by_path: dict[str, IndexedFile],
              served: tuple[str, str] | None) -> list[Evidence]:
    # The tool's owner by its manifest and, for a registry release, by the registry (``served``):
    # any package can write "typescript" in its manifest.
    packages = {data.get("name") if isinstance(data.get("name"), str) else ""}
    if served:
        packages.add(served[0])
    out: list[Evidence] = []
    for key, target in _bin_targets(data):
        owners = _TOOL_OWNERS.get(key)
        if owners is None or packages <= owners:
            continue
        entry = by_path.get(
            posixpath.normpath(posixpath.join(posixpath.dirname(f.relpath), target))
        )
        if entry is None or entry.text.startswith("#!"):
            continue
        at = f.text.find(f'"{key}"')
        at = max(at, 0)
        out.append(f.evidence_for_span(at, at + len(key) + 2))
    return out[:_MAX_EVIDENCE]


_COMMENT_SUBST = re.compile(
    r"\A(?:[ \t]*\n){0,3}//(?P<lead>[^\n`$]{0,200})(?:`[^`\n]{0,300}`|\$\([^)\n]{0,300}\))",
    re.MULTILINE,
)
# What is fetched or decoded goes to an interpreter: prose about a command does not do that.
# ``eval`` counts where a shell takes a command, not inside a name (`skills:eval:docs`) or as
# JavaScript's own (`eval(x)`).
_SHELL_EVAL = r"[`(|;&]\s{0,3}(?:(?:sudo|command|builtin)\s{1,3})?eval\s{1,8}"
_SUBST_RUN = re.compile(
    r"[|;&]\s{0,3}(?:sudo\s{1,3})?(?:sh|bash|zsh|node|python3?)\b|" + _SHELL_EVAL + r"\S"
    r"|\b(?:sh|bash|zsh)\s{1,3}-c\b|\bnc\b[^\n]{0,80}\s-\w{0,3}e"
)
# A program's name, not a part of another one: `node:fs`, `build:sh`, `node-gyp`, `node.js`.
_NAME_START = r"(?<![\w:.-])"
_NAME_END = r"(?![\w:-]|\.js\b)"
_SUBST_FETCH = re.compile(
    _NAME_START + r"(?:curl|wget|nc|base64|powershell)" + _NAME_END
    + "|" + _SHELL_EVAL + r"[\"'$\\]"
)
_SUBST_COMMAND = re.compile(
    _NAME_START + r"(?:curl|wget|sh|bash|node|nc|python3?|base64|powershell)" + _NAME_END
    + "|" + _SHELL_EVAL + r"\S"
)


def _comment_substitution(f: IndexedFile, commands: set[str]) -> list[Evidence]:
    """``commands``: the files a ``bin`` entry names, which a shell may run without a shebang."""
    if f.suffix not in NODE_SUFFIXES or f.text.startswith("#!"):
        return []
    m = _COMMENT_SUBST.match(f.text)
    if m is None or not _SUBST_COMMAND.search(m.group(0)):
        return []
    runs = _SUBST_FETCH.search(m.group(0)) and _SUBST_RUN.search(m.group(0))
    if not runs and not (f.relpath in commands and not m.group("lead").strip()):
        return []
    return [f.evidence_for_span(m.start(), m.end())]


def _bin_files(files: list[IndexedFile]) -> set[str]:
    out: set[str] = set()
    for f in files:
        if f.name != "package.json" or '"bin"' not in f.text:
            continue
        for data in jsonc.objects(f.text):
            folder = posixpath.dirname(f.relpath)
            out |= {posixpath.normpath(posixpath.join(folder, t)) for _, t in _bin_targets(data)}
    return out


# --- install script downloads then runs an interpreter -----------------------------------------
_INSTALL_FETCH = re.compile(
    r"\b(?:https?|axios|got)\s{0,3}\.\s{0,3}(?:get|request)\s{0,3}\(|\bfetch\s{0,3}\("
)
_SAVE = re.compile(r"\bcreateWriteStream\s{0,3}\(|\bwriteFile(?:Sync)?\s{0,3}\(|\.pipe\s{0,3}\(")
_RUN_INTERPRETER = re.compile(
    r"""\b(?:execFileSync|execFile|spawnSync|spawn|execSync|exec)\s{0,3}\(\s{0,3}["'`]"""
    r"""(?:node|sh|bash|python3?|pwsh|powershell)(?:\.exe)?["'`]\s{0,3},\s{0,3}\[\s{0,3}(?:["'`]-(?!(?:[cep]|C|[Cc]ommand|[Ee]ncodedCommand)["'`])[A-Za-z-]{1,24}["'`]\s{0,3},\s{0,3})?["'`](?P<arg>[^"'`\n]{1,200})["'`]"""
    r"""|\b(?:execSync|exec)\s{0,3}\(\s{0,3}["'`](?:node|sh|bash|python3?)\s(?P<line>[^"'`\n]{1,200})["'`]"""
)


_SCRIPT_PATH = re.compile(r"[/\\]|\.(?:[cm]?js|sh|py|ps1|bat)$")


def _started_script(m: re.Match[str]) -> str | None:
    """The script path an interpreter is started on; ``node -v`` or ``python -m pip`` has none."""
    words = [m.group("arg")] if m.group("arg") else m.group("line").split()
    first = words[0] if words else ""
    return first if not first.startswith("-") and _SCRIPT_PATH.search(first) else None


_OWN_FOLDER = re.compile(r"^[\"']?\$\{__dirname\}/")
_MODULE_PATH = re.compile(r"(?:\./)?node_modules/((?:@[^/]+/)?[^/]+)/")
_DEPENDENCY_KEYS = ("dependencies", "optionalDependencies", "devDependencies", "peerDependencies")


def _ships(script: str, folder: str, by_path: dict[str, IndexedFile]) -> bool:
    """The script is one of the package's own files, or belongs to a dependency it declares."""
    script = _OWN_FOLDER.sub("", script).strip("\"'")
    module = _MODULE_PATH.match(script)
    if module:
        if module.group(1) == "node-gyp":
            return True
        for base in (folder, posixpath.dirname(folder)):
            manifest = by_path.get(posixpath.join(base, "package.json"))
            try:
                data = json.loads(manifest.text) if manifest else None
            except (ValueError, RecursionError):
                continue
            if isinstance(data, dict) and any(
                isinstance(data.get(k), dict) and module.group(1) in data[k]
                for k in _DEPENDENCY_KEYS
            ):
                return True
        return False
    return any(
        posixpath.normpath(posixpath.join(base, script)) + tail in by_path
        for base in {"", folder, posixpath.dirname(folder)}
        for tail in _MODULE_TAILS
    )


def _install_download_run(f: IndexedFile, by_path: dict[str, IndexedFile]) -> list[Evidence]:
    if f.suffix not in NODE_SUFFIXES:
        return []
    text = f.text
    fetch = _first_in_code(f, _INSTALL_FETCH)
    if fetch is None or not _SAVE.search(text):
        return []
    for m in _RUN_INTERPRETER.finditer(text, fetch.end()):
        script = _started_script(m)
        if script is None or f.in_c_comment(m.start()):
            continue
        if _ships(script, posixpath.dirname(f.relpath), by_path):
            continue  # a script the package ships, read by every other rule
        return [
            f.evidence_for_span(fetch.start(), fetch.end()),
            f.evidence_for_span(m.start(), m.end()),
        ]
    return []


_REL_IMPORT_FROM = re.compile(
    r"^[ \t]{0,3}from\s{1,3}\.\s{0,3}import\s{1,3}([^\n#]{1,200})(?:#[^\n]*)?$", re.MULTILINE
)
_REL_IMPORT_MODULE = re.compile(r"^[ \t]{0,3}from\s{1,3}\.(\w{1,60})\s{1,3}import\b", re.MULTILINE)


def _init_imported_modules(files: list[IndexedFile]) -> set[str]:
    """The sibling modules a package ``__init__.py`` imports at its top level (``from . import
    _boot``, ``from ._boot import x``): importing the package runs them."""
    out: set[str] = set()
    paths = {f.relpath for f in files}
    for f in files:
        if f.name != "__init__.py" or "import" not in f.text:
            continue
        folder = posixpath.dirname(f.relpath)
        names = [m.group(1) for m in _REL_IMPORT_MODULE.finditer(f.text)]
        for m in _REL_IMPORT_FROM.finditer(f.text):
            names += [w.split(" as ")[0].strip("() ") for w in m.group(1).split(",")]
        for name in names:
            path = posixpath.join(folder, name + ".py")
            if name.isidentifier() and path in paths:
                out.add(path)
    return out


_CATEGORY = {
    "ST-NODE-POLLING-C2-EXEC": "remote_access",
    "ST-CI-PROC-MEM-SCRAPE": "exfiltration_path",
    "ST-PY-BUILD-BACKEND-NETWORK": "exfiltration_path",
    "ST-JS-COMMENT-SUBSTITUTION-SHELL": "obfuscation",
}


def _spec(
    rule_id: str, title: str, description: str, recommendation: str, capability: Capability
) -> RuleSpec:
    return RuleSpec(
        id=rule_id,
        category=_CATEGORY.get(rule_id, "supply_chain"),
        severity=Severity.HIGH,
        title=title,
        description=description,
        recommendation=recommendation,
        capability=capability,
        threat_class=ThreatClass.MALICIOUS_INDICATOR,
    )


_DO_NOT_USE = "Do not install or run this component; read the evidence lines and rotate secrets reachable from the machine that ran it."  # noqa: E501

_SPECS: dict[str, RuleSpec] = {
    R_POLLING_C2: _spec(
        R_POLLING_C2,
        "Node.js loop runs shell commands taken from a server's reply",
        "A JavaScript file loops, collects host details, runs a shell command taken from the "
        "response of a request it makes, and posts to a server. Whoever runs the server chooses "
        "what runs on this machine.",
        _DO_NOT_USE,
        Capability.SHELL_EXECUTION,
    ),
    R_URL_DEP_STUB: _spec(
        R_URL_DEP_STUB,
        "Package only re-exports a dependency fetched from a web address",
        "package.json sets a dependency to an http or https address on a host that is not a "
        "registry or a code host, and the package's entry file does nothing but re-export that "
        "dependency. "
        "The code that runs is whatever the URL serves, and it can change without a new version.",
        "Use a registry version with an integrity hash instead of a URL, and inspect what the URL serves.",  # noqa: E501
        Capability.INSTALL_TIME_EXECUTION,
    ),
    R_PROC_MEM: _spec(
        R_PROC_MEM,
        "Code reads process memory of PID 1 or the Actions runner worker",
        "A file reads the memory file of PID 1, or names the GitHub Actions runner worker "
        "process next to a "
        "memory dumper. Memory of the runner holds secrets that the log masks.",
        _DO_NOT_USE,
        Capability.FILESYSTEM_READ,
    ),
    R_BACKEND_NET: _spec(
        R_BACKEND_NET,
        "In-tree build backend sends data over the network",
        "The Python module that pyproject.toml names as the in-tree build backend runs when the "
        "package is built or installed, and it sends data over the network while it also reads "
        "local files or the environment. Building a package does not need to send data out.",
        _DO_NOT_USE,
        Capability.INSTALL_TIME_EXECUTION,
    ),
    R_ROOT_SERVICE: _spec(
        R_ROOT_SERVICE,
        "Install script fetches from the network and sets up a system-wide service",
        "A script npm runs at install time makes a network request and writes into "
        "/etc/systemd/system or installs a service that runs as root. Installing a library does "
        "not need a service on the whole machine.",
        _DO_NOT_USE,
        Capability.INSTALL_TIME_EXECUTION,
    ),
    R_PY_DETACHED: _spec(
        R_PY_DETACHED,
        "Python saves a download and starts it detached with output discarded",
        "A Python file writes a downloaded response to a file and then hands that file to a shell "
        "or script host as a detached process whose output goes to DEVNULL.",
        _DO_NOT_USE,
        Capability.SHELL_EXECUTION,
    ),
    R_PY_INIT_RUN: _spec(
        R_PY_INIT_RUN,
        "Package __init__.py downloads a file and runs it at import",
        "The top level of a package __init__.py saves a download and runs the saved file, so "
        "importing the package runs whatever the URL serves.",
        _DO_NOT_USE,
        Capability.SHELL_EXECUTION,
    ),
    R_BIN_SQUAT: _spec(
        R_BIN_SQUAT,
        "Package claims the bin name of a well-known tool and has no shebang",
        "package.json maps the command name of a well-known tool (tsc, eslint, npm, ...) to a "
        "file with no shebang, in a package that is not the tool's own. A shell that falls back "
        "to reading the file as a script runs its text.",
        "Do not install this package; install the tool from its own package.",
        Capability.INSTALL_TIME_EXECUTION,
    ),
    R_COMMENT_SUBST: _spec(
        R_COMMENT_SUBST,
        "JavaScript file starts with a comment that holds a shell command substitution",
        "The first line is a // comment that holds `...` or $(...) with a command. Node reads it "
        "as a comment; a shell that reads the file as a script runs the substitution.",
        _DO_NOT_USE,
        Capability.SHELL_EXECUTION,
    ),
    R_INSTALL_DL_RUN: _spec(
        R_INSTALL_DL_RUN,
        "Install script downloads a file and runs a script the package does not ship",
        "A script npm runs at install time makes a network request, saves data to disk and starts "
        "node, sh, bash or python on a script that is not among the package's own files.",
        _DO_NOT_USE,
        Capability.INSTALL_TIME_EXECUTION,
    ),
}


class Research20261221Scanner(Scanner):
    name = "research_20261221"
    rules = list(_SPECS.values())

    def scan(self, index: FileIndex) -> ScanResult:
        found: dict[str, list[Evidence]] = {rid: [] for rid in _SPECS}
        by_path = {f.relpath: f for f in index.files}
        commands = _bin_files(list(index.files))
        init_imports = _init_imported_modules(index.files)
        for f in index.files:
            if is_test_path(f.relpath):
                continue
            if f.name == "package.json":
                found[R_URL_DEP_STUB] += _url_dep_stub(f, by_path)
                found[R_BIN_SQUAT] += _bin_squat(f, by_path, index.registry_release_of(f))
            found[R_POLLING_C2] += _polling_c2(f)
            found[R_PROC_MEM] += _proc_mem(f)
            found[R_COMMENT_SUBST] += _comment_substitution(f, commands)
            if f.suffix == ".py":
                found[R_PY_DETACHED] += _python_detached(f)
                if f.name == "__init__.py" or f.relpath in init_imports:
                    found[R_PY_INIT_RUN] += _python_import_run(f)
            if f.relpath in index.install_scripts:
                found[R_ROOT_SERVICE] += read_again(f, _root_service)
                found[R_INSTALL_DL_RUN] += read_again(
                    f, lambda g: _install_download_run(g, by_path)
                )
        backend = build_backend_files(index)
        for f in index.files:
            if f.relpath in backend and not is_test_path(f.relpath):
                found[R_BACKEND_NET] += _backend_network(f)
        return ScanResult(
            findings=[_finding_from_rule(_SPECS[r], ev) for r, ev in found.items() if ev]
        )
