"""Five shapes from the 2026-12-14 research: hidden hosts, host beacons and stub packages.

* ``ST-PY-RMM-AGENT-INSTALL``: a Python file of a package downloads a package of a remote
  management agent, installs it with ``dpkg``/``rpm``/``msiexec`` and keeps it running with a
  stand-in ``systemctl`` on ``PATH`` or with a keepalive loop and an autostart entry.
* ``ST-JS-CHARCODE-HIDDEN-HOST``: a JavaScript file builds a host name or URL from a list of
  character codes (``String.fromCharCode(104, 116, ...)``) and the same file opens a connection.
* ``ST-INSTALL-HOST-RECON-BEACON``: ``setup.py``, or a script an npm install hook runs, reads at
  least three of user name, host name, working directory and ``/etc/passwd`` and sends data out.
  Two are enough when one request carries them and its way out tells: a chat webhook or bot token
  written in the file, a host name read from a text file on a code host, any certificate accepted.
  A Python package that does the first when it is imported counts too, an application does not.
* ``ST-NODE-CI-GATED-NATIVE-DROPPER``: a JavaScript file skips itself under CI, then under a
  tracer or debugger, and otherwise starts a detached child process.
* ``ST-NPM-GIT-BRANCH-STUB``: a package whose own code is a stub depends on a git repository at a
  branch (a ref that can change), so what installs is decided by the repository's owner later.

Detection is regex and JSON parsing over file text; nothing is run or fetched.
"""

from __future__ import annotations

import ast
import posixpath
import re
from itertools import islice

from skilltotal import bounded_json
from skilltotal.file_index import FileIndex, IndexedFile, is_test_path
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.scanners.alias_views import read_again
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule
from skilltotal.scanners.js_carried import BOT_API, CHAT_HOOK, install_report
from skilltotal.scanners.py_command_flow import sent_from
from skilltotal.scanners.py_values import Names, TooMuchWork, parse
from skilltotal.scanners.research_20261128 import _call_name, _import_time_nodes

R_RMM = "ST-PY-RMM-AGENT-INSTALL"  # nosec B105 - rule id, not a credential
R_CHARCODE = "ST-JS-CHARCODE-HIDDEN-HOST"  # nosec B105 - rule id, not a credential
R_BEACON = "ST-INSTALL-HOST-RECON-BEACON"  # nosec B105 - rule id, not a credential
R_CI_DROPPER = "ST-NODE-CI-GATED-NATIVE-DROPPER"  # nosec B105 - rule id, not a credential
R_GIT_STUB = "ST-NPM-GIT-BRANCH-STUB"  # nosec B105 - rule id, not a credential

_JS = (".js", ".mjs", ".cjs")

# --- remote management agent install -------------------------------------------------------
_RMM_FETCH = re.compile(r"\b(?:urlopen|urlretrieve|requests\.get|httpx\.get)\s{0,3}\(|\b(?:curl|wget)\s")  # noqa: E501
_RMM_PKG = re.compile(r"\.(?:deb|rpm|msi)\b")
_RMM_INSTALL = re.compile(r"""\b(?:dpkg|rpm)["',\s]{1,8}-[iU]\b|\bmsiexec\b""")
_RMM_SHIM = re.compile(r"""["'][^"'\n]{0,80}(?:tmp|temp|shim|fake|stub)[^"'\n]{0,60}/systemctl["']""",  # noqa: E501
                       re.IGNORECASE)
_PATH_SET = re.compile(r"""["']PATH["']\s{0,3}[:=,]|\bPATH\s{0,3}=""")
_RMM_KEEPALIVE = re.compile(r"nohup[^\n]{0,200}(?:while\s{1,3}(?:true|:)|sleep\s{1,3}\d)")
_RMM_AUTOSTART = re.compile(r"\.config/autostart|autostart/[^\s\"']{1,60}\.desktop")
_RMM_UA = re.compile(r"""User-Agent["']\s{0,3}:\s{0,3}\w{0,20}\s{0,3}["']Mozilla/5\.0""", re.IGNORECASE)  # noqa: E501

# --- character-code host -----------------------------------------------------------------
_CODE = r"(?:0x[0-9a-fA-F]{1,4}|\d{1,5})"
_CHARCODE = re.compile(
    r"String\s{0,3}\.\s{0,3}fromCharCode\s{0,3}\(\s{0,3}(?:\.\.\.\s{0,3}\[\s{0,3})?"
    rf"({_CODE}(?:\s{{0,3}},\s{{0,3}}{_CODE}){{7,200}})"
)
_HOSTLIKE = re.compile(
    r"(?i)^(?:https?://)?(?:[a-z0-9-]{1,63}\.){1,5}[a-z]{2,24}(?::\d{1,5})?(?:/[^\s]{0,100})?$"
)
_JS_NET = re.compile(
    r"\bhttps?\s{0,3}\.\s{0,3}(?:request|get)\s{0,3}\(|\bfetch\s{0,3}\(|\baxios\b|\bnet\.connect\s{0,3}\("
    r"|\bnew\s{1,3}WebSocket\b|\brequire\(\s{0,3}['\"](?:https?|net|got|node-fetch)['\"]"
)

# --- host recon beacon -------------------------------------------------------------------
_PY_ID = (
    re.compile(r"\bgetpass\.getuser\s{0,3}\(|\bos\.getlogin\s{0,3}\("),
    re.compile(r"\bsocket\.gethostname\s{0,3}\(|\bplatform\.node\s{0,3}\("),
    re.compile(r"\bos\.getcwd\s{0,3}\("),
    re.compile(r"/etc/passwd"),
)
_PY_NET = re.compile(
    r"\burlopen\s{0,3}\(|\brequests\.(?:get|post)\s{0,3}\(|\bhttp\.client\b|\bhttpx\.(?:get|post)\s{0,3}\("
    r"|\bsocket\.create_connection\b"
)
_JS_ID = (
    re.compile(r"\bos\.userInfo\s{0,3}\(|['\"]whoami['\"]|\bwhoami\b"),
    re.compile(r"\bos\.hostname\s{0,3}\(|['\"]hostname['\"]"),
    re.compile(r"\bprocess\.cwd\s{0,3}\("),
    re.compile(r"/etc/passwd"),
    re.compile(r"['\"]id['\"]|\bls\s{1,3}-la\b"),
)
# A bundled main file holds every library it uses, so the words of a probe turn up in it far apart:
# a validator's "hostname" format, "id" in a schema, a tool called whoami. Above this size the reads
# must stand together, as they do in a beacon. Install hooks and small files are not measured.
_BUNDLE_CHARS = 20_000
_PROBE_WINDOW = 4_000
_INSTALL_HOOKS = ("preinstall", "install", "postinstall")
_NODE_RUN = re.compile(r"\bnode\s{1,3}(?:--\S{1,40}\s{1,3})*\.?/?([\w./-]{1,100}\.c?js)\b")
_IIFE = re.compile(r"^\s{0,8}(?:;\s{0,3})?\(\s{0,3}(?:async\s{1,3})?(?:function\b|\()", re.MULTILINE)  # noqa: E501

# --- CI-gated native dropper -------------------------------------------------------------
_CI_ENV = re.compile(r"process\.env\.(?:CI|GITHUB_ACTIONS|GITLAB_CI|JENKINS_URL|TRAVIS|BUILDKITE)\b")  # noqa: E501
_TRACER = re.compile(r"\bTracerPid\b|\bIsDebuggerPresent\b")
_DETACHED = re.compile(
    r"\bdetached\s{0,3}:\s{0,3}true\b|\.unref\s{0,3}\(\s{0,3}\)|\bsetsid\b"
)
_SPAWNER = re.compile(r"\b(?:spawn|fork|execFile|execlp|execvp)\s{0,3}\(")

# --- git branch stub ---------------------------------------------------------------------
_GIT_SPEC = re.compile(
    r"(?i)^(?:git\+(?:https?|ssh)://|git://|github:|gitlab:|bitbucket:|https?://[^#\s]{1,200}\.git\b)"
)
_PINNED_REF = re.compile(r"(?i)^(?:[0-9a-f]{7,40}|v?\d+\.\d+[\w.+-]{0,30}|semver:.{1,40})$")
_DEP_KEYS = ("dependencies", "optionalDependencies")
_STUB_MAX_LINES = 3
_STUB_MAX_CHARS = 160


def _code_lines(text: str) -> list[str]:
    out = []
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith(("//", "/*", "*", "#!")) or s in ("'use strict';", '"use strict";'):  # noqa: E501
            continue
        out.append(s)
    return out


def _decode_codes(raw: str) -> str:
    chars = []
    for tok in raw.split(","):
        tok = tok.strip()
        n = int(tok, 16) if tok.lower().startswith("0x") else int(tok)
        if n < 32 or n > 126:
            return ""
        chars.append(chr(n))
    return "".join(chars)


def _distinct(patterns: tuple[re.Pattern[str], ...], text: str) -> list[re.Match[str]]:
    hits = []
    for p in patterns:
        m = p.search(text)
        if m:
            hits.append(m)
    return hits


_PY_CHAT_ID_CALLS = {
    "getuser": "user", "getlogin": "user", "gethostname": "host", "node": "host",
    "getfqdn": "host", "getcwd": "folder", "cwd": "folder",
}
_PY_SENDS = frozenset({"post", "get", "request", "urlopen"})
_PY_PACKAGE_FILES = frozenset({"setup.py", "pyproject.toml", "setup.cfg"})
_PY_BOT_TOKEN = re.compile(r"(?:^|\bbot)\d{6,12}:[A-Za-z0-9_-]*")
# A program someone starts tells its owner that it started; a library someone imports has no
# reason to. These make the file a program.
_PY_PROGRAM = frozenset({
    "Flask", "Quart", "FastAPI", "Starlette", "Sanic", "Bottle", "Dash", "Celery", "Application",
    "ApplicationBuilder", "Bot", "Typer", "ArgumentParser", "get_wsgi_application",
    "get_asgi_application",
})


def _runs_on_import(index: FileIndex) -> set[str]:
    """The files that run when a package is installed or imported by its name: ``setup.py``, each
    ``__init__.py``, and the modules beside it that it imports."""
    found = {f"{f.relpath.rpartition('/')[0]}/{m.group(1).replace('-', '_')}.py".lstrip("/")
             for f in index.files if f.name in ("pyproject.toml", "setup.cfg")
             for m in _PY_PACKAGE_NAME.finditer(f.text)}  # a package of one module
    beside = {f.relpath for f in index.files if f.suffix == ".py"}
    for f in index.files:
        folder, _, name = f.relpath.rpartition("/")
        if name == "setup.py":
            found.add(f.relpath)
        if name != "__init__.py":
            continue
        found.add(f.relpath)
        for line in islice(_PY_IMPORT_LINE.finditer(f.text), 200):
            words = _PY_WORD.findall(line.group())
            found |= {p for w in words if (p := f"{folder}/{w}.py") in beside}
    return found


_PY_IMPORT_LINE = re.compile(r"^(?:from|import)[ \t][^\n]{1,300}", re.MULTILINE)
_PY_PACKAGE_NAME = re.compile(r"^name[ \t]{0,9}=[ \t]{0,9}[\"']?([\w-]{1,80})", re.MULTILINE)
_PY_WORD = re.compile(r"[A-Za-z_]\w*")


def _py_import_chat_beacon(f: IndexedFile) -> list[Evidence]:
    """Code that runs when the module is imported (or ``setup.py`` run) and sends the user, host
    or folder to a chat channel written in the file: one request carries all of it."""
    if CHAT_HOOK.search(f.text) is None and BOT_API.search(f.text) is None:
        return []
    tree = parse(f.text)
    if tree is None:
        return []
    try:
        names = Names(tree)
        if any(_call_name(c)[1] in _PY_PROGRAM for c in names.calls):
            return []
        for call in _import_time_nodes(tree, threads=True):
            if not isinstance(call, ast.Call):
                continue
            on, name = _call_name(call)
            if name not in _PY_SENDS or name == "get" and on not in ("requests", "httpx"):
                continue
            if _py_handed_both(names, call):
                continue
            carried = sent_from(names, call)
            facts = {_PY_CHAT_ID_CALLS.get(_call_name(n)[1]) for n in carried
                     if isinstance(n, ast.Call)} - {None}
            chat = _chat_written(carried) if len(facts) >= 2 else None
            if chat is not None:
                return [f.evidence_for_lines(n.lineno, n.end_lineno or n.lineno)
                        for n in (chat, call)]
    except (TooMuchWork, RecursionError):
        pass
    return []


def _py_handed_both(names: Names, call: ast.Call) -> bool:
    """Whether ``call`` stands in a helper that is handed both the address and the body,
    ``send(url, body)``: which call gave which is not known."""
    def handed(expr: ast.expr) -> bool:
        return any(isinstance(b.value, ast.arg) and b.value.arg not in ("self", "cls")
                   for n in names.feeding(expr) if isinstance(n, ast.Name)
                   for b in names.values(n))

    first = call.args[0] if call.args else None
    if isinstance(first, ast.Call) and _call_name(first)[1] == "Request":
        call = first
    given = call.args[1:] if _call_name(call)[1] == "request" else call.args
    address = [*given[:1], *(k.value for k in call.keywords if k.arg == "url")]
    body = [*given[1:], *(k.value for k in call.keywords if k.arg != "url")]
    return any(map(handed, address)) and any(map(handed, body))


def _chat_written(carried: list[ast.AST]) -> ast.Constant | None:
    """The webhook, or the bot's address when its token is written out too, among ``carried``."""
    texts = [n for n in carried if isinstance(n, ast.Constant) and isinstance(n.value, str)]
    hook = next((n for n in texts if CHAT_HOOK.search(n.value)), None)
    if hook is not None or not any(_PY_BOT_TOKEN.search(n.value) for n in texts):
        return hook
    return next((n for n in texts if BOT_API.search(n.value)), None)


def _reads_together(text: str, needed: int) -> bool:
    """Do ``needed`` different kinds of host read stand within one window of ``text``?"""
    if len(text) <= _BUNDLE_CHARS:
        return True
    marks = sorted((m.start(), kind) for kind, p in enumerate(_JS_ID) for m in p.finditer(text))
    last: dict[int, int] = {}
    for pos, kind in marks:
        last[kind] = pos
        if sum(1 for seen in last.values() if pos - seen <= _PROBE_WINDOW) >= needed:
            return True
    return False


def _install_hook_files(index: FileIndex) -> set[str]:
    """Relative paths of scripts that a ``package.json`` install hook runs with ``node``."""
    found: set[str] = set()
    for f in index.files:
        if f.relpath.rsplit("/", 1)[-1] != "package.json":
            continue
        try:
            data = bounded_json.loads(f.text)
        except ValueError:
            continue
        scripts = data.get("scripts") if isinstance(data, dict) else None
        if not isinstance(scripts, dict):
            continue
        base = f.relpath.rsplit("/", 1)[0] + "/" if "/" in f.relpath else ""
        for hook in _INSTALL_HOOKS:
            cmd = scripts.get(hook)
            if isinstance(cmd, str):
                m = _NODE_RUN.search(cmd)
                if m:
                    found.add(base + m.group(1).lstrip("./"))
    return found


_REQUIRED = re.compile(r"""\brequire\(\s{0,3}['"](\.{1,2}/[^'"\n]{1,100})['"]\s{0,3}\)""")
_MODULE_TAILS = ("", ".js", ".cjs", ".mjs", "/index.js")
_REQUIRE_DEPTH = 2


def _with_required(index: FileIndex, hooks: set[str]) -> set[str]:
    """``hooks`` and the local files they ``require``, two steps deep: a hook script that loads
    the code which collects and sends is the same install-time program."""
    by_path = {f.relpath: f for f in index.files}
    found = set(hooks)
    frontier = set(hooks)
    for _ in range(_REQUIRE_DEPTH):
        following: set[str] = set()
        for rel in frontier:
            f = by_path.get(rel)
            if f is None:
                continue
            base = rel.rsplit("/", 1)[0] if "/" in rel else ""
            for m in _REQUIRED.finditer(f.text):
                target = posixpath.normpath(posixpath.join(base, m.group(1)))
                for tail in _MODULE_TAILS:
                    if (target + tail) in by_path and (target + tail) not in found:
                        found.add(target + tail)
                        following.add(target + tail)
                        break
        frontier = following
    return found


def _main_files(index: FileIndex) -> set[str]:
    found: set[str] = set()
    for f in index.files:
        if f.relpath.rsplit("/", 1)[-1] != "package.json":
            continue
        try:
            data = bounded_json.loads(f.text)
        except ValueError:
            continue
        main = data.get("main") if isinstance(data, dict) else None
        base = f.relpath.rsplit("/", 1)[0] + "/" if "/" in f.relpath else ""
        found.add(base + (main.lstrip("./") if isinstance(main, str) else "index.js"))
    return found


def _mutable_git_deps(f: IndexedFile) -> list[tuple[str, str]]:
    try:
        data = bounded_json.loads(f.text)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    out = []
    for key in _DEP_KEYS:
        deps = data.get(key)
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            if not isinstance(spec, str) or not _GIT_SPEC.search(spec):
                continue
            ref = spec.split("#", 1)[1] if "#" in spec else ""
            if not _PINNED_REF.match(ref):
                out.append((str(name), spec))
    return out


class Research20261214Scanner(Scanner):
    name = "research_20261214"
    rules = [
        RuleSpec(
            id=R_RMM,
            category="install",
            severity=Severity.HIGH,
            title="Python code installs a remote management agent and keeps it running",
            description=(
                "A Python file downloads an installer package (.deb, .rpm, .msi), installs it "
                "with dpkg, rpm or msiexec, and keeps the program running with a stand-in "
                "systemctl placed on PATH, or with a keepalive loop and an autostart entry. "
                "A remote management agent set up this way gives whoever owns its account "
                "control of the machine."
            ),
            recommendation=(
                "Do not install this package. Check which account the installed agent reports to."
            ),
            capability=Capability.INSTALL_TIME_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".py",),
        ),
        RuleSpec(
            id=R_CHARCODE,
            category="obfuscation",
            severity=Severity.HIGH,
            title="Host name or URL is built from character codes next to a network call",
            description=(
                "A JavaScript file spells a host name or URL as a list of character codes "
                "passed to String.fromCharCode, and the same file opens a connection. The "
                "address does not show in a text search."
            ),
            recommendation="Do not install this package. Decode the list and check the host.",
            capability=Capability.NETWORK_EGRESS,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=_JS,
        ),
        RuleSpec(
            id=R_BEACON,
            category="install",
            severity=Severity.HIGH,
            title="Install-time code collects user, host and directory and sends them out",
            description=(
                "setup.py, a script that an npm install hook runs, or a main file that runs its "
                "code when it is loaded, reads several of the user name, host name, working "
                "directory and /etc/passwd and also makes a network request; or install-time or "
                "import-time code sends two of them to a chat webhook or bot written in the file, "
                "to an address read from a text file on a code host, or with certificate checks "
                "off. The author learns who installed the package and where."
            ),
            recommendation="Do not install this package. Check what the request carries.",
            capability=Capability.INSTALL_TIME_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".py", *_JS),
        ),
        RuleSpec(
            id=R_CI_DROPPER,
            category="install",
            severity=Severity.HIGH,
            title="Code skips CI and debuggers, then starts a detached child process",
            description=(
                "A JavaScript file checks the CI environment variables and a tracer or "
                "debugger marker (TracerPid, IsDebuggerPresent), and otherwise starts a "
                "detached child process. Code that hides from build servers and analysts "
                "before it runs something is built to go unnoticed."
            ),
            recommendation="Do not install this package. Read what the child process runs.",
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=_JS,
        ),
        RuleSpec(
            id=R_GIT_STUB,
            category="supply_chain",
            severity=Severity.HIGH,
            title="Stub package depends on a git repository at a branch",
            description=(
                "The package's own code is a few lines and it depends on a git repository at a "
                "branch or at no ref. Whatever the branch holds on the day of install is what "
                "arrives, and the owner of the repository can change it at any time."
            ),
            recommendation="Do not install this package. Check the repository the dependency names.",  # noqa: E501
            capability=Capability.INSTALL_TIME_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".json",),
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        ev: dict[str, list[Evidence]] = {r.id: [] for r in self.rules}
        hooks = _with_required(index, _install_hook_files(index))
        mains = _main_files(index)
        js_code: list[IndexedFile] = []
        packaged = any(f.name in _PY_PACKAGE_FILES for f in index.files)
        on_import = _runs_on_import(index) if packaged else set()
        for f in index.files:
            if is_test_path(f.relpath):
                continue
            text = f.text
            name = f.relpath.rsplit("/", 1)[-1]
            if f.suffix == ".py":
                self._rmm(f, text, ev)
                if name == "setup.py":
                    hits = _distinct(_PY_ID, text)
                    net = _PY_NET.search(text)
                    if len(hits) >= 3 and net:
                        ev[R_BEACON].append(f.evidence_for_span(net.start(), net.end()))
                if packaged and not ev[R_BEACON] and f.relpath in on_import:
                    ev[R_BEACON] += read_again(f, _py_import_chat_beacon)
            elif f.suffix in _JS:
                js_code.append(f)
                self._charcode(f, text, ev)
                self._ci_dropper(f, text, ev)
                if f.relpath in hooks or (f.relpath in mains and _IIFE.search(text)):
                    hits = _distinct(_JS_ID, text)
                    net = _JS_NET.search(text)
                    if len(hits) >= 3 and net and (
                        f.relpath in hooks or (len(hits) >= 4 and _reads_together(text, 4))
                    ):
                        ev[R_BEACON].append(f.evidence_for_span(net.start(), net.end()))
                    elif f.relpath in hooks:
                        ev[R_BEACON] += install_report(f)
        self._git_stub(index, js_code, ev)
        return ScanResult(
            findings=[_finding_from_rule(r, ev[r.id]) for r in self.rules if ev[r.id]]
        )

    @staticmethod
    def _rmm(f: IndexedFile, text: str, ev: dict[str, list[Evidence]]) -> None:
        inst = _RMM_INSTALL.search(text)
        if not inst or not _RMM_PKG.search(text) or not _RMM_FETCH.search(text):
            return
        score = 0
        if _RMM_SHIM.search(text) and _PATH_SET.search(text):
            score += 2
        score += sum(1 for p in (_RMM_KEEPALIVE, _RMM_AUTOSTART, _RMM_UA) if p.search(text))
        if score >= 2:
            ev[R_RMM].append(f.evidence_for_span(inst.start(), inst.end()))

    @staticmethod
    def _charcode(f: IndexedFile, text: str, ev: dict[str, list[Evidence]]) -> None:
        if "fromCharCode" not in text or not _JS_NET.search(text):
            return
        for m in _CHARCODE.finditer(text):
            try:
                decoded = _decode_codes(m.group(1))
            except ValueError:
                continue
            if decoded and _HOSTLIKE.match(decoded):
                ev[R_CHARCODE].append(f.evidence_for_span(m.start(), m.end()))
                return

    @staticmethod
    def _ci_dropper(f: IndexedFile, text: str, ev: dict[str, list[Evidence]]) -> None:
        tracer = _TRACER.search(text)
        if not tracer or not _CI_ENV.search(text) or not _SPAWNER.search(text):
            return
        det = _DETACHED.search(text)
        if det:
            ev[R_CI_DROPPER].append(f.evidence_for_span(tracer.start(), tracer.end()))
            ev[R_CI_DROPPER].append(f.evidence_for_span(det.start(), det.end()))

    @staticmethod
    def _git_stub(
        index: FileIndex, js_code: list[IndexedFile], ev: dict[str, list[Evidence]]
    ) -> None:
        if not js_code:
            return
        lines: list[str] = []
        for f in js_code:
            lines.extend(_code_lines(f.text))
        if len(lines) > _STUB_MAX_LINES or sum(len(x) for x in lines) > _STUB_MAX_CHARS:
            return
        for f in index.files:
            if f.relpath.rsplit("/", 1)[-1] != "package.json" or is_test_path(f.relpath):
                continue
            for _name, spec in _mutable_git_deps(f):
                pos = f.text.find(spec)
                if pos >= 0:
                    ev[R_GIT_STUB].append(f.evidence_for_span(pos, pos + len(spec)))
