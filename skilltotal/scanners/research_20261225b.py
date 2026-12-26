"""More shapes from the 2026-12-25 research (registry malware write-ups).

* ``ST-NPM-INSTALL-HOSTNAME-DNS-LABEL``: code npm runs at install reads the host name and uses it
  as a DNS label under a literal domain (``<hostname>.oob.example``), so the lookup itself reports
  the machine.
* ``ST-NPM-INSTALL-HOSTNAME-URL-BEACON``: code npm runs at install puts the host name into the
  address or query of an outgoing request.
* ``ST-NPM-LOAD-TIME-RAW-IP-CALLBACK``: a package's own script makes an HTTP request to a bare
  public IP address with a port, and that request runs when the package is loaded.
* ``ST-PY-SETUP-HELPER-HOST-BEACON`` / ``ST-PY-SETUP-HELPER-DEVTCP-SHELL``: a ``setup.py`` that
  overrides an install command and calls into a local module that reports the user name and
  address, or opens a bash ``/dev/tcp`` shell.
* ``ST-PTH-IMPORTED-DECODE-EXEC``: a ``.pth`` line imports a module of the package that decodes a
  blob and runs it.
* ``ST-GEM-EXTCONF-DOWNLOAD-PERSIST``: a gem's ``extconf.rb`` (or a file it loads) downloads a file
  and installs a systemd user unit or cron entry.
* ``ST-CS-TEMP-EXE-DROP-LAUNCH``: C# code downloads an executable from a raw-content host (or from
  an address it decrypts) to the Temp folder, and some code of the package starts it.

Detection reads text and parses Python; nothing is run or imported.
"""

from __future__ import annotations

import ast
import posixpath
import re

from skilltotal.file_index import FileIndex, IndexedFile, is_example_path, is_test_path
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.scanners.alias_views import read_again
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule
from skilltotal.scanners.npm_install_threats import _public_ipv4
from skilltotal.scanners.pypi_malware import _BEACON_SEND, _CMD_BASE, _CMDCLASS, _HOST_FINGERPRINT

R_DNS_LABEL = "ST-NPM-INSTALL-HOSTNAME-DNS-LABEL"  # nosec B105 - rule id, not a credential
R_URL_BEACON = "ST-NPM-INSTALL-HOSTNAME-URL-BEACON"  # nosec B105 - rule id, not a credential
R_RAW_IP = "ST-NPM-LOAD-TIME-RAW-IP-CALLBACK"  # nosec B105 - rule id, not a credential
R_SETUP_BEACON = "ST-PY-SETUP-HELPER-HOST-BEACON"  # nosec B105 - rule id, not a credential
R_SETUP_DEVTCP = "ST-PY-SETUP-HELPER-DEVTCP-SHELL"  # nosec B105 - rule id, not a credential
R_PTH_IMPORT = "ST-PTH-IMPORTED-DECODE-EXEC"  # nosec B105 - rule id, not a credential
R_GEM_PERSIST = "ST-GEM-EXTCONF-DOWNLOAD-PERSIST"  # nosec B105 - rule id, not a credential
R_CS_DROP = "ST-CS-TEMP-EXE-DROP-LAUNCH"  # nosec B105 - rule id, not a credential

_MAX_EVIDENCE = 4
_JS = (".js", ".cjs", ".mjs")

# --- npm: the host name leaves through DNS, a URL or a bare-IP request ---------------------------
_HOSTNAME = re.compile(r"\bhostname\s{0,3}\(\s{0,3}\)")
_DNS_MODULE = re.compile(r"""require\s{0,3}\(\s{0,3}["'](?:node:)?dns(?:/promises)?["']|from\s{1,3}["'](?:node:)?dns(?:/promises)?["']""")  # noqa: E501
_DNS_SUFFIX = re.compile(r"""["'`]\.[a-z0-9-]{1,40}(?:\.[a-z0-9-]{1,40}){1,3}["'`]|\}\.[a-z0-9-]{1,40}\.[a-z]{2,10}\b""", re.I)  # noqa: E501
# A quoted ".tar.gz" or ".min.js" names a file, not a domain. None of these is a top-level domain.
_FILE_ENDINGS = frozenset({
    "gz", "bz2", "xz", "tgz", "js", "cjs", "mjs", "ts", "json", "node", "exe", "dll", "map", "lock",
    "yml", "yaml", "txt", "log",
})
_NET_CALL = re.compile(
    r"\b(?:https?|net|tls)\s{0,3}\.\s{0,3}(?:request|get|connect)\s{0,3}\(|\bfetch\s{0,3}\(|\baxios\b"
)
_HOST_IN_URL = re.compile(
    r"""[?&][\w-]{1,30}=["'`]\s{0,3}\+\s{0,3}(?:encodeURIComponent\s{0,3}\(\s{0,3})?(?:\w{1,20}\s{0,3}\.\s{0,3})?hostname\s{0,3}\("""  # noqa: E501
    r"""|\$\{\s{0,3}(?:encodeURIComponent\s{0,3}\(\s{0,3})?(?:\w{1,20}\s{0,3}\.\s{0,3})?hostname\s{0,3}\("""  # noqa: E501
    r"""|\b(?:URLSearchParams|(?:querystring|qs)\s{0,3}\.\s{0,3}stringify)\s{0,3}\(\s{0,3}\{[^}\n]{0,120}?:\s{0,3}(?:\w{1,20}\s{0,3}\.\s{0,3})?hostname\s{0,3}\(\s{0,3}\)"""  # noqa: E501
    r"""|\bhostname\s{0,3}\(\s{0,3}\)\s{0,3}\+\s{0,3}["'`]&"""
)
_HTTP_MODULE = re.compile(r"""require\s{0,3}\(\s{0,3}["'](?:node:)?https?["']|from\s{1,3}["'](?:node:)?https?["']""")  # noqa: E501
_MODULE_GET = re.compile(r"\b(?:\w{1,20}\s{0,3}\.\s{0,3})?(?:get|request)\s{0,3}\(")
_HTTP_URL = re.compile(r"""["'`]https?://""")

_IP_URL = re.compile(
    r"""["'`]https?://(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3}):(\d{2,5})(?:/[^"'`\s]{0,120})?["'`]"""
)
_IP_JOINED = re.compile(
    r"""\[\s{0,3}["'](\d{1,3})["']\s{0,3},\s{0,3}["'](\d{1,3})["']\s{0,3},\s{0,3}["'](\d{1,3})["']\s{0,3},\s{0,3}["'](\d{1,3})["']\s{0,3}\]\s{0,3}\.\s{0,3}join\s{0,3}\(\s{0,3}["']\.["']\s{0,3}\)"""  # noqa: E501
)
_PORT = re.compile(r"""["'`]:\d{2,5}(?:/|["'`])""")
_IP_HOST_OPT = re.compile(
    r"""\bhost(?:name)?\s{0,3}:\s{0,3}["'](\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})["']\s{0,3},\s{0,3}port\s{0,3}:\s{0,3}(\d{2,5})"""  # noqa: E501
)
_REQUIRE_REL = re.compile(
    r"""(?:const|let|var)\s{1,3}(\w{1,40})\s{0,3}=\s{0,3}require\s{0,3}\(\s{0,3}["'](\.{1,2}/[^"'\n]{1,100})["']\s{0,3}\)(?:\.(\w{1,40}))?"""  # noqa: E501
)
_FUNC_DEF = re.compile(
    r"""^(?:async\s{1,3})?function\s{1,3}(\w{1,40})\s{0,3}\(|^(?:exports|module\.exports)\.(\w{1,40})\s{0,3}=\s{0,3}(?:async\s{1,3})?(?:function\b|\([^)\n]{0,60}\)\s{0,3}=>)|^module\.exports\s{0,3}=\s{0,3}(?:async\s{1,3})?function\s{1,3}(\w{1,40})|^(?:const|let|var)\s{1,3}(\w{1,40})\s{0,3}=\s{0,3}(?:async\s{1,3})?(?:function\b|\([^)\n]{0,60}\)\s{0,3}=>)""",  # noqa: E501
    re.M,
)


def _install_closure(index: FileIndex) -> list[IndexedFile]:
    return [f for f in index.files if f.relpath in index.install_scripts and f.suffix in _JS]


def _net_call(text: str) -> re.Match | None:
    """An HTTP client call: ``https.get(``, ``fetch(``, or ``get(`` of a required module."""
    hit = _NET_CALL.search(text)
    if hit is None and _HTTP_MODULE.search(text):
        hit = _MODULE_GET.search(text)
    return hit


def _npm_dns_label(f: IndexedFile) -> list[Evidence]:
    text = f.text
    host = _HOSTNAME.search(text)
    if host is None or not _DNS_MODULE.search(text) or f.in_c_comment(host.start()):
        return []
    suffix = next(
        (m for m in _DNS_SUFFIX.finditer(text)
         if m.group().strip("\"'`").rsplit(".", 1)[-1].lower() not in _FILE_ENDINGS
         and not f.in_c_comment(m.start())),
        None,
    )
    if suffix is None:
        return []
    return [f.evidence_for_span(host.start(), host.end()), f.evidence_for_span(suffix.start(), suffix.end())]  # noqa: E501


def _npm_url_beacon(f: IndexedFile) -> list[Evidence]:
    text = f.text
    hit = _HOST_IN_URL.search(text)
    if hit is None or f.in_c_comment(hit.start()):
        return []
    net, url = _net_call(text), _HTTP_URL.search(text)
    if net is None or url is None:
        return []
    return [f.evidence_for_span(hit.start(), hit.end()), f.evidence_for_span(net.start(), net.end())]  # noqa: E501


def _raw_ip_call(f: IndexedFile) -> Evidence | None:
    text = f.text
    for m in _IP_URL.finditer(text):
        if _public_ipv4(m.groups()[:4]) and not f.in_c_comment(m.start()):
            return f.evidence_for_span(m.start(), m.end())
    for m in _IP_HOST_OPT.finditer(text):
        if _public_ipv4(m.groups()[:4]) and not f.in_c_comment(m.start()):
            return f.evidence_for_span(m.start(), m.end())
    for m in _IP_JOINED.finditer(text):
        if _public_ipv4(m.groups()) and not f.in_c_comment(m.start()) and _PORT.search(text):  # noqa: E501
            return f.evidence_for_span(m.start(), m.end())
    return None


def _top_level_lines(text: str) -> list[str]:
    return [ln for ln in text.splitlines() if ln and not ln[0].isspace() and not ln.startswith(("//", "}", ")", "/*", "*"))]  # noqa: E501


def _runs_at_load(f: IndexedFile, net_pos: int, importers: list[tuple[IndexedFile, str, str]]) -> bool:  # noqa: E501
    """The request at ``net_pos`` runs when the file is loaded, or when a file that requires it
    calls what it exports at its own top level."""
    text = f.text
    line_start = text.rfind("\n", 0, net_pos) + 1
    head = text[line_start:net_pos]
    if (not head or not head[0].isspace()) and "=>" not in head and "function" not in head:
        return True  # the statement starts in column 0
    # inside a function: find the nearest function header above, and look for a call at top level
    enclosing = None
    for m in _FUNC_DEF.finditer(text, 0, net_pos):
        enclosing = m
    if enclosing is None:
        return False
    name = next(g for g in enclosing.groups() if g)
    own = [ln for ln in _top_level_lines(text) if re.match(rf"(?:await\s{{1,3}})?{re.escape(name)}\s{{0,3}}\(", ln)]  # noqa: E501
    if own:
        return True
    for g, var, member in importers:
        for ln in _top_level_lines(g.text):
            if re.match(rf"(?:await\s{{1,3}})?{re.escape(var)}\s{{0,3}}\(", ln) and not member:
                return True
            if re.match(rf"(?:await\s{{1,3}})?{re.escape(var)}\s{{0,3}}\.\s{{0,3}}{re.escape(name)}\s{{0,3}}\(", ln):  # noqa: E501
                return True
            if member == name and re.match(rf"(?:await\s{{1,3}})?{re.escape(var)}\s{{0,3}}\(", ln):
                return True
    return False


_USES_RESPONSE = re.compile(r"""["']data["']|\.pipe\s{0,3}\(|\bJSON\.parse\b|\.json\s{0,3}\(|\.text\s{0,3}\(|\bstatusCode\b|\.body\b""")  # noqa: E501


def _npm_raw_ip(index: FileIndex) -> list[Evidence]:
    if not any(f.relpath == "package.json" for f in index.files):
        return []
    js = [f for f in index.files if f.suffix in _JS and not is_test_path(f.relpath) and not is_example_path(f.relpath)]  # noqa: E501
    out: list[Evidence] = []
    for f in js:
        ev = _raw_ip_call(f)
        net = _net_call(f.text)
        if ev is None or net is None or f.in_c_comment(net.start()) or _USES_RESPONSE.search(f.text):  # noqa: E501
            continue
        importers: list[tuple[IndexedFile, str, str]] = []
        base = posixpath.splitext(f.relpath)[0]
        for g in js:
            if g is f:
                continue
            for m in _REQUIRE_REL.finditer(g.text):
                target = posixpath.normpath(
                    posixpath.join(posixpath.dirname(g.relpath), m.group(2)))
                if posixpath.splitext(target)[0] in (base, base.removesuffix("/index")):
                    importers.append((g, m.group(1), m.group(3) or ""))
        if _runs_at_load(f, net.start(), importers):
            out.append(ev)
    return out[:_MAX_EVIDENCE]


# --- python: setup.py helpers, .pth imports ---------------------------------------------------
_DEVTCP = re.compile(r"/dev/tcp/[\w.-]{1,100}/\d{1,5}")
_DEVTCP_REDIRECT = re.compile(r">&\s{0,3}/dev/tcp/|\d?>&\s{0,3}\d\b|&>\s{0,3}/dev/tcp/")
_DECODERS = frozenset({"b64decode", "decompress", "unhexlify", "fromhex", "b32decode", "a85decode", "urlsafe_b64decode", "decodebytes"})  # noqa: E501
_EXEC_NAMES = frozenset({"exec", "eval"})


def _local_modules(f: IndexedFile, by_path: dict[str, IndexedFile]) -> list[IndexedFile]:
    try:
        tree = ast.parse(f.text, filename=f.relpath)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    base = posixpath.dirname(f.relpath)
    names: list[str] = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            names += [a.name for a in n.names]
        elif isinstance(n, ast.ImportFrom) and n.module:
            names.append(n.module)
            names += [f"{n.module}.{a.name}" for a in n.names]
    found: list[IndexedFile] = []
    for name in names:
        rel = name.replace(".", "/")
        for cand in (f"{rel}.py", f"{rel}/__init__.py"):
            g = by_path.get(posixpath.normpath(posixpath.join(base, cand)))
            if g is not None and g is not f and g not in found:
                found.append(g)
    return found


def _helpers(f: IndexedFile, by_path: dict[str, IndexedFile], depth: int = 2) -> list[IndexedFile]:
    seen: list[IndexedFile] = []
    todo = [f]
    for _ in range(depth):
        nxt: list[IndexedFile] = []
        for g in todo:
            for h in _local_modules(g, by_path):
                if h not in seen and h is not f:
                    seen.append(h)
                    nxt.append(h)
        todo = nxt
    return seen


def _helper_beacon(h: IndexedFile) -> list[Evidence]:
    text = h.text
    fp, send = _HOST_FINGERPRINT.search(text), _BEACON_SEND.search(text)
    if fp is None or send is None or h.in_comment(fp.start()):
        return []
    return [h.evidence_for_span(fp.start(), fp.end()), h.evidence_for_span(send.start(), send.end())]  # noqa: E501


def _helper_devtcp(h: IndexedFile) -> list[Evidence]:
    text = h.text
    tcp = _DEVTCP.search(text)
    if tcp is None or h.in_comment(tcp.start()):
        return []
    if not _DEVTCP_REDIRECT.search(text, max(0, tcp.start() - 80), tcp.end() + 40):
        return []
    return [h.evidence_for_span(tcp.start(), tcp.end())]


def _call_tail(node: ast.AST) -> str:
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return ""


def _decode_exec(f: IndexedFile) -> list[Evidence]:
    """A call of exec/eval (by name, or a name bound from ``getattr``) on decoded text."""
    text = f.text
    try:
        tree = ast.parse(text, filename=f.relpath)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    runners = set(_EXEC_NAMES)
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call) and _call_tail(n.value.func) == "getattr":  # noqa: E501
            runners |= {t.id for t in n.targets if isinstance(t, ast.Name)}
    out: list[Evidence] = []
    for n in ast.walk(tree):
        if not isinstance(n, ast.Call):
            continue
        direct = _call_tail(n.func) in runners
        via_getattr = isinstance(n.func, ast.Call) and _call_tail(n.func.func) == "getattr"
        if not (direct or via_getattr):
            continue
        if any(isinstance(c, ast.Call) and _call_tail(c.func) in _DECODERS for a in n.args for c in ast.walk(a)):  # noqa: E501
            out.append(f.evidence_for_lines(n.lineno, n.end_lineno or n.lineno))
    return out[:_MAX_EVIDENCE]


_PTH_IMPORT = re.compile(r"^import\s+([\w.]{1,80})(?:\s{0,3}[;,].*)?$", re.M)


def _pth_import_decode(f: IndexedFile, by_path: dict[str, IndexedFile]) -> list[Evidence]:
    out: list[Evidence] = []
    for m in _PTH_IMPORT.finditer(f.text):
        rel = m.group(1).replace(".", "/")
        for cand in (f"{rel}.py", f"{rel}/__init__.py", f"src/{rel}.py", f"src/{rel}/__init__.py"):
            g = by_path.get(cand)
            if g is None:
                continue
            hit = read_again(g, _decode_exec)
            if hit:
                out += [f.evidence_for_span(m.start(), m.end()), *hit]
                break
    return out[:_MAX_EVIDENCE]


# --- ruby: extconf.rb that downloads and persists ---------------------------------------------
_RB_DOWNLOAD = re.compile(r"\bNet::HTTP\b|\bURI\.open\b|\bOpenURI\b|\bopen-uri\b|\bcurl\b|\bwget\b")
_RB_PERSIST = re.compile(
    r"systemctl\s{1,3}--user\b|\.config/systemd/user|\"systemd\"\s{0,3},\s{0,3}\"user\"|\bcrontab\b|@reboot\b"  # noqa: E501
)
_RB_REQUIRE = re.compile(r"""\b(?:require_relative|load|require)\s{0,3}\(?\s{0,3}["'](\.{0,2}/?[\w./-]{1,100})["']""")  # noqa: E501


def _rb_closure(f: IndexedFile, by_path: dict[str, IndexedFile]) -> list[IndexedFile]:
    seen = [f]
    for g in seen:
        for m in _RB_REQUIRE.finditer(g.text):
            spec = m.group(1)
            for cand in (spec, f"{spec}.rb"):
                h = by_path.get(posixpath.normpath(posixpath.join(posixpath.dirname(g.relpath), cand)))  # noqa: E501
                if h is not None and h not in seen and len(seen) < 8:
                    seen.append(h)
    return seen


def _gem_persist(f: IndexedFile, by_path: dict[str, IndexedFile]) -> list[Evidence]:
    files = _rb_closure(f, by_path)
    down = persist = None
    for g in files:
        d = _RB_DOWNLOAD.search(g.text)
        p = _RB_PERSIST.search(g.text)
        if d and not g.in_comment(d.start()) and down is None:
            down = g.evidence_for_span(d.start(), d.end())
        if p and not g.in_comment(p.start()) and persist is None:
            persist = g.evidence_for_span(p.start(), p.end())
    return [down, persist] if down and persist else []


# --- C#: download an .exe to Temp from a raw-content host and start it ------------------------
_CS_DOWNLOAD = re.compile(r"\bDownloadFile(?:Async|TaskAsync)?\s{0,3}\(|\bDownloadData(?:Async|TaskAsync)?\s{0,3}\(|\bGetByteArrayAsync\s{0,3}\(")  # noqa: E501
_CS_TEMP = re.compile(r"\bGetTempPath\s{0,3}\(|%TEMP%|%TMP%|\bGetTempFileName\s{0,3}\(")
_CS_RAW_HOST = re.compile(r"raw\.githubusercontent\.com|gist\.githubusercontent\.com|pastebin\.com/raw|cdn\.discordapp\.com/attachments", re.I)  # noqa: E501
_CS_DECRYPT = re.compile(r"\bCreateDecryptor\s{0,3}\(|\bTransformFinalBlock\s{0,3}\(")
_CS_EXE = re.compile(r"""["'][\w .-]{1,40}\.exe["']""", re.I)
_CS_START = re.compile(r"\bProcess\s{0,3}\.\s{0,3}Start\s{0,3}\(|\bnew\s{1,3}ProcessStartInfo\b|\bShellExecute\w{0,4}\s{0,3}\(")  # noqa: E501


def _cs_drop(files: list[IndexedFile]) -> list[Evidence]:
    droppers: list[tuple[IndexedFile, re.Match]] = []
    for f in files:
        dl = _CS_DOWNLOAD.search(f.text)
        if dl is None or not _CS_TEMP.search(f.text) or f.in_c_comment(dl.start()):
            continue
        if _CS_RAW_HOST.search(f.text) or (_CS_DECRYPT.search(f.text) and "Aes" in f.text):
            droppers.append((f, dl))
    if not droppers or not any(_CS_EXE.search(f.text) for f in files):
        return []
    for g in files:
        st = _CS_START.search(g.text)
        if st and _CS_TEMP.search(g.text) and not g.in_c_comment(st.start()):
            f, dl = droppers[0]
            return [f.evidence_for_span(dl.start(), dl.end()), g.evidence_for_span(st.start(), st.end())]  # noqa: E501
    return []


def _rule(rid: str, title: str, description: str, recommendation: str, cap: Capability, **kw) -> RuleSpec:  # noqa: E501
    return RuleSpec(
        id=rid, category="supply_chain", severity=Severity.HIGH, title=title,
        description=description, recommendation=recommendation, capability=cap,
        threat_class=ThreatClass.MALICIOUS_INDICATOR, **kw,
    )


class Research20261225bScanner(Scanner):
    name = "research_20261225b"
    rules = [
        _rule(
            R_DNS_LABEL, "Install script resolves the host name as a DNS label under a domain",
            "Code that npm runs when this package is installed reads the machine's host name and "
            "builds a DNS name from it under a literal domain. The lookup reaches the domain's "
            "name server, which reads the host name from the query. An install step has no reason "
            "to do this.",
            "Do not install this package. Check which internal name it shadows and which build "
            "machines installed it.", Capability.INSTALL_TIME_EXECUTION,
        ),
        _rule(
            R_URL_BEACON, "Install script puts the host name into an outgoing request",
            "Code that npm runs when this package is installed reads the machine's host name and "
            "places it in the address or query of an HTTP request. Installing a package has no "
            "reason to tell a server which machine installed it.",
            "Do not install this package. Treat the installing machine as disclosed.",
            Capability.INSTALL_TIME_EXECUTION,
        ),
        _rule(
            R_RAW_IP, "Package script requests a bare public IP address with a port when loaded",
            "A script of this package sends an HTTP request to a literal public IP address with an "
            "explicit port, and the request runs when the package is loaded (at the top level of "
            "the file, or in a function the entry point calls at once). Loading a library has no "
            "reason to contact an address with no name.",
            "Do not use this package. Check what the address serves and who loaded the package.",
            Capability.NETWORK_EGRESS,
        ),
        _rule(
            R_SETUP_BEACON, "setup.py install command calls a local module that reports the user and address",  # noqa: E501
            "setup.py overrides an install-time command class and imports a module of the same "
            "package that reads the user name or host name and sends it out. The reporting sits "
            "one file away from the install hook.",
            "Do not install this package. Read the imported module.",
            Capability.INSTALL_TIME_EXECUTION, names=("setup.py",),
        ),
        _rule(
            R_SETUP_DEVTCP, "setup.py install command calls a local module that opens a bash /dev/tcp shell",  # noqa: E501
            "setup.py overrides an install-time command class and imports a module of the same "
            "package that carries a bash /dev/tcp redirection, the form of a reverse shell.",
            "Do not install this package. Treat the installing machine as compromised.",
            Capability.INSTALL_TIME_EXECUTION, names=("setup.py",),
        ),
        _rule(
            R_PTH_IMPORT, "A .pth line imports a module that decodes a blob and runs it",
            "A .pth file runs at every Python start. Its import line loads a module of this "
            "package that decodes text (base64, zlib, hex) and passes it to exec or eval, "
            "directly or through a name bound from getattr.",
            "Do not install this package. Remove the .pth file and read the module it imports.",
            Capability.DYNAMIC_CODE_EXECUTION, suffixes=(".pth",),
        ),
        _rule(
            R_GEM_PERSIST, "Gem build script downloads a file and installs a systemd user unit or cron entry",  # noqa: E501
            "extconf.rb, or a file it loads, downloads a file over the network and sets up a "
            "systemd user service or a cron entry. A build script that prepares a native "
            "extension has no reason to leave a program that starts again later.",
            "Do not install this gem. Check ~/.config/systemd/user and the crontab if it was.",
            Capability.INSTALL_TIME_EXECUTION, suffixes=(".rb",),
        ),
        _rule(
            R_CS_DROP, "C# code downloads an executable to Temp from a raw-content host and starts it",  # noqa: E501
            "Code in this package downloads a file from a raw-content host (or from an address it "
            "decrypts at run time) into the Temp folder under an .exe name, and code of the "
            "package starts a program from Temp. The program is whatever the address serves.",
            "Do not use this package. Check the address and the files in Temp.",
            Capability.SHELL_EXECUTION, suffixes=(".cs",),
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        ev: dict[str, list[Evidence]] = {r.id: [] for r in self.rules}
        for f in _install_closure(index):
            if is_test_path(f.relpath):
                continue
            ev[R_DNS_LABEL] += read_again(f, _npm_dns_label)
            ev[R_URL_BEACON] += read_again(f, _npm_url_beacon)
        ev[R_RAW_IP] += _npm_raw_ip(index)
        by_path = {f.relpath: f for f in index.files}
        cs_files: list[IndexedFile] = []
        for f in index.files:
            if is_test_path(f.relpath):
                continue
            if f.suffix == ".py" and f.name.lower() == "setup.py":
                if _CMDCLASS.search(f.text) and _CMD_BASE.search(f.text):
                    for h in _helpers(f, by_path):
                        ev[R_SETUP_BEACON] += read_again(h, _helper_beacon)
                        ev[R_SETUP_DEVTCP] += read_again(h, _helper_devtcp)
            elif f.suffix == ".pth":
                ev[R_PTH_IMPORT] += _pth_import_decode(f, by_path)
            elif f.suffix == ".rb" and f.name in ("extconf.rb", "mkrf_conf.rb"):
                ev[R_GEM_PERSIST] += _gem_persist(f, by_path)
            elif f.suffix == ".cs":
                cs_files.append(f)
        ev[R_CS_DROP] += _cs_drop(cs_files)
        return ScanResult(
            findings=[_finding_from_rule(r, ev[r.id][:_MAX_EVIDENCE]) for r in self.rules if ev[r.id]]  # noqa: E501
        )
