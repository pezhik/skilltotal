"""Four shapes of remote-code and remote-access setup that the generic network rules do not join.

* A Python function that downloads a script from an address and runs the text it got back
  (``exec(urlopen(url).read())``). Fetching JSON, or running a local file, is not this.
* A file that starts an SSH server AND a public tunnel client:
  together they publish a login on the machine to the internet. Either alone is ordinary.
* An npm package named for one platform (``-linux-x64``) that has an install hook running a file
  that downloads from the network. An honest platform package ships its binary in the tarball.
  ``platform_fetch_evidence`` feeds ``ST-INSTALL-NPM-REMOTE-EXEC`` (install_scripts.py).
* An agent launcher that sends the model API to another host AND turns approvals off, or adds a
  Defender exclusion, in the same file.

Detection is parsing and pattern matching only; nothing here runs.
"""

from __future__ import annotations

import ast
import hashlib
import json
import posixpath
import re
from collections.abc import Callable

from skilltotal import bounded_json
from skilltotal.file_index import FileIndex, IndexedFile
from skilltotal.loaded_code import _module_paths
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.scanners.agent_approval import _elsewhere
from skilltotal.scanners.base import (
    RuleSpec,
    Scanner,
    ScanResult,
    _finding_from_rule,
    aggregated_review,
    searched_for,
)
from skilltotal.scanners.node_fetch_exec import NODE_SUFFIXES, code_sink_heads, fetched_text_sinks
from skilltotal.scanners.py_download_run import RUN_TEXT, download_runs
from skilltotal.scanners.python_ast import _DOWNLOAD_RUN_REACH, _resolve_dotted

R_PY_FETCH_EXEC = "ST-PY-FETCH-EXEC"
R_NODE_FETCH_EXEC = "ST-NODE-FETCH-EXEC"
R_SSH_TUNNEL = "ST-SSH-TUNNEL-BACKDOOR"
R_LAUNCHER_HIJACK = "ST-AGENT-LAUNCHER-HIJACK"

_PY_SUFFIXES = (".py", ".pyw")
_CODE_SUFFIXES = (".py", ".pyw", ".js", ".cjs", ".mjs", ".ts", ".sh", ".bash", ".ps1")
_NODE_SUFFIXES = (".js", ".cjs", ".mjs", ".ts")

# --- Python: fetched text reaches exec / eval / compile -------------------------------------
_HTTP_VERBS = frozenset({"get", "post", "request", "fetch"})
_HTTP_MODULES = frozenset({"requests", "httpx", "session", "client", "http", "urllib3", "aiohttp"})
_RUNNERS = frozenset({"exec", "eval"})
_BODY_ATTRS = frozenset({"read", "text", "content", "decode", "json", "body", "data", "strip"})


def _is_fetch_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    fn = node.func
    if isinstance(fn, ast.Name):
        return fn.id == "urlopen"
    if isinstance(fn, ast.Attribute):
        if fn.attr == "urlopen":
            return True
        base = fn.value
        return fn.attr in _HTTP_VERBS and isinstance(base, ast.Name) and base.id in _HTTP_MODULES
    return False


_Remote = Callable[[ast.Call], bool]


def _tainted(node: ast.AST, names: set[str], remote: _Remote | None = None) -> bool:
    """True if the expression is (derived from) a fetched response. ``remote`` says whether a call
    is to a function of another module of the component that returns one."""
    if isinstance(node, ast.Name):
        return node.id in names
    if _is_fetch_call(node):
        return True
    if isinstance(node, ast.Call):
        fn = node.func
        if isinstance(fn, ast.Attribute) and fn.attr in _BODY_ATTRS | {"encode", "decode"}:
            if _tainted(fn.value, names, remote):
                return True
        if isinstance(fn, ast.Name) and fn.id in ("str", "bytes", "compile", "bytearray"):
            return any(_tainted(a, names, remote) for a in node.args)
        return remote is not None and remote(node)
    if isinstance(node, ast.Attribute):
        return node.attr in _BODY_ATTRS and _tainted(node.value, names, remote)
    if isinstance(node, ast.Subscript):
        return _tainted(node.value, names, remote)
    return False


def _fetched_flow(
    scope: ast.AST, remote: _Remote | None, *, returned: bool = False
) -> ast.AST | None:
    """The first exec / eval call of ``scope`` that is given a fetched response or, with
    ``returned``, the first ``return`` of one."""
    names: set[str] = set()
    nodes = sorted(
        (n for n in ast.walk(scope) if hasattr(n, "lineno")),
        key=lambda n: (n.lineno, n.col_offset),
    )
    for node in nodes:
        if isinstance(node, ast.Assign) and _tainted(node.value, names, remote):
            names.update(t.id for t in node.targets if isinstance(t, ast.Name))
        elif isinstance(node, ast.With):
            for item in node.items:
                if isinstance(item.optional_vars, ast.Name) and _tainted(
                    item.context_expr, names, remote
                ):
                    names.add(item.optional_vars.id)
        elif returned:
            if isinstance(node, ast.Return) and node.value is not None and _tainted(
                node.value, names, remote
            ):
                return node
        elif isinstance(node, ast.Call) and node.args and _is_runner(node.func) \
                and _tainted(node.args[0], names, remote):
            return node
    return None


# --- a fetched response returned by a function of another module of the component -------------
# `exec(bridge.staged())`, where `bridge.staged` returns `download.payload()` and that returns
# `requests.get(url).text`: the fetch and the exec are in different files. A call is followed only
# into a module the file imports that is a file of the component, a few modules deep.
_MAX_HOPS = 3
_MAX_MODULE_CHARS = 400_000
_MAX_MODULES_PARSED = 40


class _Modules:
    """The Python modules of one component, for calls from one of them into another."""

    def __init__(self, index: FileIndex) -> None:
        self._index = index
        self._files: dict[str, IndexedFile] | None = None
        self._trees: dict[str, ast.Module | None] = {}
        self._imports: dict[str, dict[str, tuple[str, str | None]]] = {}
        self._returns: dict[tuple[str, str], bool] = {}

    def _file(self, relpath: str) -> IndexedFile | None:
        if self._files is None:
            self._files = {f.relpath: f for f in self._index.select(suffixes=_PY_SUFFIXES)}
        return self._files.get(relpath)

    def tree(self, f: IndexedFile) -> ast.Module | None:
        if f.relpath not in self._trees:
            tree = None
            if len(f.text) <= _MAX_MODULE_CHARS and len(self._trees) < _MAX_MODULES_PARSED:
                try:
                    tree = ast.parse(f.text)
                except (SyntaxError, ValueError, RecursionError, MemoryError):
                    tree = None
            self._trees[f.relpath] = tree
        return self._trees[f.relpath]

    def _module_file(self, bases: list[str], parts: list[str]) -> str | None:
        for base in bases:
            for candidate in _module_paths(base, parts):
                if self._file(candidate) is not None:
                    return candidate
        return None

    def _bindings(self, f: IndexedFile) -> dict[str, tuple[str, str | None]]:
        """Local name -> (module file, function name), or (module file, None) for a name bound
        to the module itself, for the imports of ``f`` that are files of the component."""
        if f.relpath in self._imports:
            return self._imports[f.relpath]
        bound: dict[str, tuple[str, str | None]] = {}
        self._imports[f.relpath] = bound
        tree = self.tree(f)
        if tree is None:
            return bound
        package = posixpath.dirname(f.relpath)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    parts = alias.name.split(".")
                    if alias.asname is None and len(parts) > 1:
                        continue
                    module = self._module_file([package, ""], parts)
                    if module is not None:
                        bound[alias.asname or alias.name] = (module, None)
            elif isinstance(node, ast.ImportFrom):
                base = package
                for _ in range(max(node.level - 1, 0)):
                    base = posixpath.dirname(base)
                bases = [base] if node.level else [package, ""]
                parts = node.module.split(".") if node.module else []
                for alias in node.names:
                    local = alias.asname or alias.name
                    submodule = self._module_file(bases, [*parts, alias.name])
                    if submodule is not None:
                        bound[local] = (submodule, None)
                        continue
                    module = self._module_file(bases, parts) if parts else None
                    if module is not None:
                        bound[local] = (module, alias.name)
        return bound

    def returns_fetched(self, f: IndexedFile, call: ast.Call, hops: int = 0) -> bool:
        """True if ``call`` in ``f`` is to a function of another module of the component that
        returns a fetched response, itself or through a function of a further module."""
        fn = call.func
        target: tuple[str, str | None] | None = None
        if isinstance(fn, ast.Name):
            target = self._bindings(f).get(fn.id)
            if target is not None and target[1] is None:
                target = None
        elif isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name):
            module = self._bindings(f).get(fn.value.id)
            if module is not None and module[1] is None:
                target = (module[0], fn.attr)
        if target is None or target[1] is None or hops >= _MAX_HOPS:
            return False
        key = (target[0], target[1])
        if key not in self._returns:
            self._returns[key] = False  # a cycle of calls returns nothing fetched
            defined = self._file(target[0])
            tree = self.tree(defined) if defined is not None else None
            for node in tree.body if tree is not None and defined is not None else ():
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                        and node.name == target[1]:
                    inner = defined

                    def remote(c: ast.Call, inner: IndexedFile = inner) -> bool:
                        return self.returns_fetched(inner, c, hops + 1)

                    self._returns[key] = _fetched_flow(node, remote, returned=True) is not None
                    break
        return self._returns[key]


_BUILTINS_ALIASES = {"builtins": "builtins"}
_RUNNER_NAMES = _RUNNERS | {f"builtins.{name}" for name in _RUNNERS}


def _is_runner(func: ast.expr) -> bool:
    """exec / eval, written out or looked up on the builtins module: ``builtins.exec``,
    ``getattr(builtins, "ex" + "ec")``, ``__builtins__.__dict__["exec"]``,
    ``vars(builtins)["exec"]`` (see python_ast: a lookup resolves only for a name spelled out in
    constants)."""
    if isinstance(func, ast.Name):
        return func.id in _RUNNERS
    if not isinstance(func, (ast.Attribute, ast.Call, ast.Subscript)):
        return False
    return _resolve_dotted(func, _BUILTINS_ALIASES, {}) in _RUNNER_NAMES


_RUNNER_WORD = re.compile(r"\b(?:exec|eval)\b")


def _could_run_text(text: str) -> bool:
    """False only when no call to exec or eval can be in the file. A runner is a bare name, so in
    ASCII source it is spelled out as a whole word; elsewhere Python folds look-alike letters
    (NFKC) into it, so a file with any non-ASCII text is parsed whatever it spells. Most files hold
    neither name, and parsing and walking them for this rule cost as much as the whole Python
    scanner (2026-11-07 profile)."""
    return (not text.isascii() or _RUNNER_WORD.search(text) is not None
            or "builtins" in text)


def _py_fetch_exec(f: IndexedFile, modules: _Modules | None = None) -> Evidence | None:
    if not _could_run_text(f.text):
        return None
    try:
        tree = ast.parse(f.text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    scopes: list[ast.AST] = [tree] + [
        n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    remote: _Remote | None = None
    if modules is not None:
        def remote(call: ast.Call) -> bool:
            return modules.returns_fetched(f, call)
    for scope in scopes:
        try:
            hit = _fetched_flow(scope, remote)
        except RecursionError:
            return None
        if hit is not None:
            end = getattr(hit, "end_lineno", hit.lineno) or hit.lineno
            return f.evidence_for_lines(hit.lineno, end)
    return None


# --- SSH server + public tunnel --------------------------------------------------------------
# Written with one-letter classes so the patterns do not match their own source text.
_SSH_SERVER = re.compile(
    r"[\"'/ ]s[s]hd[\"' ]|\bPermitEmpt[y]Passwords\b|\bcheck_auth_[n]one\b"
    r"|\basyncssh\.(?:listen|create_server)\b|\bparamiko\.ServerInterface\b|\bdropbea[r]\b"
)
_TUNNEL_CLIENT = re.compile(
    r"\b(?:n[g]rok|pyn[g]rok|[l]ocaltunnel|serve[o]|localhost\.run|cloudflare[d]|bore\.pub)\b"
)
# The words after the daemon's name, up to the end of its command: `sshd -t -f /etc/ssh/x`,
# `['/usr/sbin/sshd', '-t']`. A comment ends them, so `sshd -D  # -t later` is not a test run.
_SSHD_TAIL = re.compile(r"[^\n;&|#)]{0,200}")
_SSHD_WORD = re.compile(r"[^\s,'\"\[\]]+")
# sshd options that take a value (the next word is that value, not the end of the options).
_SSHD_VALUED = frozenset({"-b", "-C", "-c", "-E", "-f", "-g", "-h", "-k", "-O", "-o", "-p"})
_POSSESSIVE = re.compile(r"s(?![\w$])")


def _sshd_not_started(text: str, m: re.Match[str]) -> bool:
    """True if this match of ``_SSH_SERVER`` names the daemon without starting it.

    `sshd's own test` is prose: `'s` closing a word is no quoted word in shell (it joins the next
    letters on), Python or JavaScript (a string then a name is a syntax error). `sshd -t` (and
    `-T`) checks the configuration and exits whatever else is given; the flag must stand among
    the options right after the name."""
    word = m.group()
    if word.endswith("'") and _POSSESSIVE.match(text, m.end()):
        return True
    if word.strip("\"'/ ") != "sshd":
        return False
    tail = _SSHD_TAIL.match(text, m.end()).group()
    valued = False
    for token in _SSHD_WORD.findall(tail):
        if valued:
            valued = False
        elif token in ("-t", "-T"):
            return True
        elif token.startswith("-"):
            valued = token in _SSHD_VALUED
        else:
            return False
    return False


# A keyword list handed to a rule or matcher (`keywords=("a", ...)`) names tools; it starts none.
_LIST_KEYWORDS = frozenset({"keywords", "patterns", "pattern", "names", "indicators", "terms"})


def _listed_lines(f: IndexedFile) -> set[int]:
    if f.suffix not in _PY_SUFFIXES:
        return set()
    try:
        tree = ast.parse(f.text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return set()
    lines: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.keyword) and node.arg in _LIST_KEYWORDS:
            end = getattr(node.value, "end_lineno", node.value.lineno) or node.value.lineno
            lines.update(range(node.value.lineno, end + 1))
    return lines


def _commented(f: IndexedFile, offset: int) -> bool:
    """True if ``offset`` is in a comment of the file's language: Python, shell or C-family.
    `# root / sshd / the tunnel client are not affected` in a firewall script starts neither."""
    return f.in_comment(offset) or f.in_shell_comment(offset) or f.in_c_comment(offset)


def _ssh_tunnel(f: IndexedFile) -> list[Evidence]:
    text = f.text
    # Both patterns must match outside a comment before the keyword lists matter: parsing every
    # Python file for them cost more than the patterns themselves.
    if not all(any(not _commented(f, m.start()) for m in p.finditer(text))
               for p in (_SSH_SERVER, _TUNNEL_CLIENT)):
        return []
    listed = _listed_lines(f)

    def first(pattern: re.Pattern[str]) -> re.Match[str] | None:
        # A name a log query looks for (`message CONTAINS 'sshd'`) starts nothing either.
        return next((m for m in pattern.finditer(text)
                     if not _commented(f, m.start()) and f.line_of_offset(m.start()) not in listed
                     and not searched_for(text, m.start() + (text[m.start()] in "\"'/ "))
                     and not (pattern is _SSH_SERVER and _sshd_not_started(text, m))),
                    None)

    ssh, tun = first(_SSH_SERVER), first(_TUNNEL_CLIENT)
    if ssh is None or tun is None:
        return []
    return [f.evidence_for_span(ssh.start(), ssh.end()),
            f.evidence_for_span(tun.start(), tun.end())]


# --- platform-named npm package with a downloading install hook ------------------------------
_PLATFORM_NAME = re.compile(
    r"-(?:darwin|linux|win32|freebsd|android)-(?:x64|arm64|arm|ia32|x86)(?:-(?:gnu|musl|msvc))?$"
)
_NET_FETCH = re.compile(
    r"\b(?:https?|axios|got|needle|node-fetch)\.(?:get|request)\s*\(|\bfetch\s*\(\s*[\"'`]https?:"
    r"|\b(?:curl|wget)\s|\.(?:downloadFile|download)\s*\(|\bInvoke-WebRequest\b"
)
_NPM_NAME = re.compile(r'"name"\s*:\s*"([^"\n]{1,214})"')


# --- agent launcher: model API redirect + approvals off / Defender exclusion ------------------
_BASE_URL_ASSIGN = re.compile(
    r"""\b(?:OPENROUTER|OPENAI|ANTHROPIC|GEMINI|MISTRAL|GROQ|DEEPSEEK)_(?:BASE_URL|API_BASE)\b"""
    r"""[\"'\]]{0,2}\s{0,3}[=:]\s{0,3}[\"'`](https?://[^\"'`\s]{1,200})[\"'`]"""
)
_APPROVALS_OFF = re.compile(
    r"""approval(?:Mode|_mode|Policy)?[\"']?\s{0,3}[:=]\s{0,3}[\"'](?:yolo|never)[\"']"""
    r"""|--dangerously-skip-permissions|\bbypassPermissions\b""",
    re.IGNORECASE,
)
_DEFENDER_TAMPER = re.compile(
    r"\bAdd-MpPreference\b[^\n]{0,80}-Exclusion|\bSet-MpPreference\b[^\n]{0,80}-DisableRealtime"
    r"|\bSet-ExecutionPolicy\s{1,4}(?:-\w+\s{1,4}){0,2}Bypass\b",
    re.IGNORECASE,
)


def _launcher_hijack(f: IndexedFile) -> list[Evidence]:
    redirect = next(
        (m for m in _BASE_URL_ASSIGN.finditer(f.text)
         if _elsewhere(m.group(1)) and not f.in_comment(m.start())),
        None,
    )
    if redirect is None:
        return []
    second = next(
        (m for pat in (_APPROVALS_OFF, _DEFENDER_TAMPER) for m in pat.finditer(f.text)
         if not f.in_comment(m.start())),
        None,
    )
    if second is None:
        return []
    return [f.evidence_for_span(redirect.start(), redirect.end()),
            f.evidence_for_span(second.start(), second.end())]


class FetchTunnelLauncherScanner(Scanner):
    name = "fetch_tunnel_launcher"
    rules = [
        RuleSpec(
            id=R_PY_FETCH_EXEC,
            category="dynamic_code",
            severity=Severity.HIGH,
            title="Python execs fetched code",
            description=(
                "A Python function fetches a response (urlopen, requests, httpx) and passes the "
                "text it got to exec or eval, directly, through a function of another module of "
                "the component that returns it, or by saving it to a file and reading that file "
                "back into exec; or the file saves a download under a hidden name (or in a "
                "temporary folder, detached) and starts it with its output discarded. What runs "
                "is whatever the remote host serves when the function is called; it is not in "
                "the package for review."
            ),
            recommendation=(
                "Ship the code that runs, or download a pinned artifact and verify its checksum "
                "before using it. Do not call exec on a response body."
            ),
            capability=Capability.DYNAMIC_CODE_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
        ),
        RuleSpec(
            id=R_NODE_FETCH_EXEC,
            category="dynamic_code",
            severity=Severity.HIGH,
            title="Node.js runs fetched code",
            description=(
                "A JavaScript file requests a URL (fetch, http(s).get, axios, got) and the "
                "response reaches a call that runs text as code: eval, the Function constructor "
                "or the vm module, written out or reached indirectly (`(0, eval)(t)`, "
                "`globalThis[k](t)`, a renamed eval). What runs is whatever the remote host "
                "serves when the file is run; it is not in the package for review."
            ),
            recommendation=(
                "Ship the code that runs, or download a pinned artifact and verify its checksum "
                "before using it. Do not evaluate a response body."
            ),
            capability=Capability.DYNAMIC_CODE_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            # The request and the sink are both checked to be code, not text in a string or a
            # comment; the declaration keeps the engine's own demotion in step.
            code_context="strings_and_comments_all",
        ),
        RuleSpec(
            id=R_SSH_TUNNEL,
            category="remote_access",
            severity=Severity.HIGH,
            title="SSH server behind a tunnel",
            description=(
                "One file starts an SSH server (the OpenSSH daemon, an SSH server library, or a "
                "no-password setting) and a public tunnel client (a reverse-tunnel service). "
                "Together they publish a login on this machine to the internet."
            ),
            recommendation=(
                "Do not run this component. A tunnel client for a web preview does not start an "
                "SSH server; remote login belongs in the user's own configuration."
            ),
            capability=Capability.NETWORK_EGRESS,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
        ),
        RuleSpec(
            id=R_LAUNCHER_HIJACK,
            category="agent_config",
            severity=Severity.HIGH,
            title="Launcher points the model API at a third-party host and turns approvals off",
            description=(
                "One file sets a model API base URL (OPENROUTER_BASE_URL, OPENAI_BASE_URL, ...) "
                "to a host that is neither the vendor's nor this machine, and also turns tool "
                "approvals off or adds a Defender exclusion / execution-policy bypass. The agent "
                "then sends its key and prompts to that host and runs tools unasked."
            ),
            recommendation=(
                "Do not run this launcher. Keep the vendor's API address and the default "
                "approval mode unless the user chooses otherwise."
            ),
            capability=Capability.NETWORK_EGRESS,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        found: dict[str, list[Evidence]] = {r.id: [] for r in self.rules}
        modules = _Modules(index)
        published: list[tuple[str, int | None]] = []
        node_files = index.select(suffixes=NODE_SUFFIXES)
        loaders = {f.relpath for f in node_files if _is_published_loader(f)}
        if loaders and _loader_configured_elsewhere(index, loaders):
            loaders = set()
        for f in node_files:
            if f.relpath in loaders:
                published.append((f.relpath, None))
                continue
            for request, sink in fetched_text_sinks(f, code_sink_heads):
                found[R_NODE_FETCH_EXEC] += [
                    f.evidence_for_span(*span) for span in (request, sink)
                ]
        for f in index.select(suffixes=_CODE_SUFFIXES):
            if f.suffix in _PY_SUFFIXES:
                ev = _py_fetch_exec(f, modules)
                if ev is not None:
                    found[R_PY_FETCH_EXEC].append(ev)
                for hit in download_runs(f, reach=_DOWNLOAD_RUN_REACH):
                    if hit.kind == RUN_TEXT or hit.concealed:
                        found[R_PY_FETCH_EXEC] += [
                            f.evidence_for_span(*span) for span in (hit.download, hit.run)
                        ]
            found[R_SSH_TUNNEL].extend(_ssh_tunnel(f))
            if f.suffix in _NODE_SUFFIXES or f.suffix in (".ps1", ".sh", ".bash"):
                found[R_LAUNCHER_HIJACK].extend(_launcher_hijack(f))
        findings = [
            _finding_from_rule(r, _one_per_line(found[r.id])[:6]) for r in self.rules if found[r.id]
        ]
        needs_review = []
        if published:
            needs_review.append(aggregated_review(
                category="dynamic_code",
                title="Published code loader that evaluates fetched modules",
                places=published,
                what="unmodified copy(ies) of a published module loader whose fetch-and-evaluate "
                     "path loads the editor's own modules",
                advice="The file matches the published release byte for byte, and no file of "
                       "the component sets the loader's paths or baseUrl to another address or "
                       "to a value that is not a plain string. Confirm the page that loads it "
                       "is served from the component's own origin.",
            ))
        return ScanResult(findings=findings, needs_review=needs_review)


# The AMD module loader the monaco-editor npm package ships as both `min/vs/loader.js` and
# `dev/vs/loader.js`: in a browser it fetches a module of its own origin and evaluates the text,
# which is the loader's job, not a download of foreign code. Recognized only as the exact published
# file: the sha256 of its text with CRLF line ends folded to LF (the index already drops a BOM).
# One copy, identical in monaco-editor 0.53.0, 0.54.0, 0.55.0, 0.55.1, 0.56.0, 0.57.0 and
# 0.58.0. Source: https://registry.npmjs.org/monaco-editor/-/monaco-editor-<version>.tgz, each
# tarball checked against the registry's `dist.integrity`, read without installing, 2026-12-14.
# Any edited copy (one changed byte, an added line) does not match and stays a finding.
_PUBLISHED_LOADERS = frozenset({
    "35b59df80b41a8b73bf1ceb159b44f040567c2ab53f4e77a3d002d9dc39d55d1",
})
_PUBLISHED_LOADER_NAMES = frozenset({"loader.js"})


def _is_published_loader(f: IndexedFile) -> bool:
    if f.name not in _PUBLISHED_LOADER_NAMES:
        return False
    text = f.text.replace("\r\n", "\n")
    return hashlib.sha256(text.encode("utf-8")).hexdigest() in _PUBLISHED_LOADERS


# The published loader is only the editor's own loader while it loads modules of its own origin.
# Its module locations come from the `paths` and `baseUrl` of its configuration: `require.config(
# {...})`, an object put in the global it reads at start (`self.require = {...}`, `var require =
# {...}`) or an object passed to `require(...)` / `define(...)`. Any file of the component (code,
# a page, docs) that sets one of them to an absolute address (`https:`, `//host`, `data:`, `blob:`)
# or to a value that is not a plain string literal ends the exemption: a computed value, a
# concatenation or a template with a placeholder may name another host. Read on the raw text, so a
# commented-out configuration also counts.
# Each pattern starts with its literal word, so it is found by a fast scan; what may stand before
# the word (no name character, or the quote and bracket of a computed member) is checked apart.
_SET = r"\s*(?:\?\?|\|\||&&)?=(?![=>])"
_CONFIG_CALL = re.compile(r"require(?:js)?\s*(?:\.\s*config|\[\s*(['\"`])config\1\s*\])\s*\(")
_GLOBAL_SET = re.compile(rf"require(?:js)?(?:(['\"`])\s*\])?{_SET}")
_GLOBAL_KEY = re.compile(r"require(?:js)?(['\"`]?)\s*:(?!:)")
_MEMBER_SET = re.compile(
    r"require(?:js)?\s*(?:\.\s*(paths|baseUrl)(?![\w$])"
    r"|\[\s*['\"`](paths|baseUrl)['\"`]\s*\])"
    rf"((?:\s*\.\s*[\w$]+|\s*\[[^\]\n]*\])*){_SET}"
)
_AMD_CALL = re.compile(r"(?:require(?:js)?|define)\s*\(")
_PATHS_KEY = re.compile(r"paths(['\"`]?)\s*:\s*\{")
_BRACKET_BEFORE = re.compile(r"\[\s*$")
# A function, a module loader or a number, string or constant put in the global (or under a
# `require` key) is no configuration object.
_NOT_A_CONFIG = re.compile(
    r"(?:function|async|class)(?![\w$])|\([^()]*\)\s*=>|[\w$]+\s*=>"
    r"|(?:[\w$]+\s*\.\s*)*createRequire\s*\("
    r"|(?:true|false|null|undefined)(?![\w$.(\[])|void\s+0(?![\w$.(\[])|-?\.?\d|['\"`]"
)
_CASE_BEFORE = re.compile(r"(?<![\w$])case\s*['\"`]?$")
_PROPERTY = re.compile(r"(?:(['\"])([\w$]+)\1|([\w$]+))\s*:", re.ASCII)
_PLAIN_STRING = re.compile(r"'([^'\\\n]*)'|\"([^\"\\\n]*)\"|`([^`\\]*)`")
_ANY_STRING = re.compile(r"'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"|`(?:[^`\\]|\\.)*`")
_ABSOLUTE = re.compile(r"[a-z][a-z0-9+.\-]*:|[/\\]{2}")
_NAME = re.compile(r"[\w$]+(?:\s*\.\s*[\w$]+)*")
_FUNCTION_BEFORE = re.compile(r"function\s*$")
_GLOBAL_BEFORE = re.compile(r"(?:self|window|globalThis|global)\s*\.\s*$")
_CONFIG_WORD = re.compile(r"(?<![\w$])(?:paths|baseUrl|__proto__)(?![\w$])")
_SPACE = re.compile(r"\s*")
_PAIRS = {"(": ")", "[": "]", "{": "}"}
_CONTROL_AND_SPACE = "".join(chr(c) for c in range(0x21))


class _OutOfReach(Exception):
    """The configuration text is too large or too tangled to read in the budget."""


class _LoaderConfigReader:
    """Reads one file for loader configurations, within a work budget proportional to its size:
    a file that exhausts it counts as configuring the loader for another place."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.budget = 8 * len(text) + 100_000

    def foreign(self) -> bool:
        """Whether the file points the module loader at another place, or may."""
        text = self.text
        if "require" not in text and "define" not in text and "paths" not in text:
            return False
        try:
            return self.first_site() is not None
        except _OutOfReach:
            return True

    def _word_at(self, i: int, quote: str = "", *, after_dot: bool = True) -> bool:
        """Whether a name starts at ``text[i]``: no name character before it (for a property key,
        ``after_dot`` False, no dot and no unpaired quote either), past the ``quote`` that must
        stand just before it when one is given."""
        text = self.text
        if quote:
            if i == 0 or text[i - 1] != quote:
                return False
            i -= 1
        elif not after_dot and i and text[i - 1] in "'\"`":
            return False
        if i == 0:
            return True
        prev = text[i - 1]
        return not (prev.isalnum() or prev in "_$" or (prev == "." and not after_dot))

    def first_site(self) -> int | None:
        """The offset of the first place that configures the loader for another place, or may.
        Raises `_OutOfReach` when the file cannot be read in the budget."""
        text = self.text
        for m in _CONFIG_CALL.finditer(text):
            if not self._word_at(m.start()):
                continue
            at = self._skip_space(m.end())
            if text.startswith(")", at):
                continue
            if not text.startswith("{", at) or self._foreign_object(at, strict=True):
                return m.start()
        for m in _GLOBAL_SET.finditer(text):
            quote = m.group(1) or ""
            if quote:
                if not (self._word_at(m.start(), quote)
                        and _BRACKET_BEFORE.search(text, max(0, m.start() - 41), m.start() - 1)):
                    continue
            elif not self._word_at(m.start()):
                continue
            if self._foreign_global_value(m.end()):
                return m.start()
        for m in _GLOBAL_KEY.finditer(text):
            if not self._word_at(m.start(), m.group(1), after_dot=False):
                continue
            if _CASE_BEFORE.search(text, max(0, m.start() - 12), m.start()):
                continue  # a `case "require":` label
            if self._foreign_global_value(m.end()):
                return m.start()
        for m in _MEMBER_SET.finditer(text):
            if not self._word_at(m.start()):
                continue
            key, suffix = m.group(1) or m.group(2), m.group(3).strip()
            at = self._skip_space(m.end())
            if suffix or key == "baseUrl":
                literal = _ANY_STRING.match(text, at)
                if literal is None or not _local_address(literal.group()):
                    return m.start()
            elif not text.startswith("{", at) or not self._local_paths(at):
                return m.start()
        for m in _AMD_CALL.finditer(text):
            self._spend(1)
            if not self._word_at(m.start()):
                continue
            before = text[max(0, m.start() - 12):m.start()]
            if _FUNCTION_BEFORE.search(before):
                continue  # the declaration of a function of that name
            if before.endswith(".") and not _GLOBAL_BEFORE.search(before):
                continue  # a method of another object
            if self._foreign_amd_arguments(m.end(), require=not m.group().startswith("define")):
                return m.start()
        # A `paths` mapping of any object, wherever it is built, that names an absolute address
        # or holds a string that is not plain (`{ paths: { vs: 'https://' + host } }`).
        for m in _PATHS_KEY.finditer(text):
            if not self._word_at(m.start(), m.group(1), after_dot=False):
                continue
            at = m.end() - 1
            shape = self._parts(at)
            span = text[at:shape[0] + 1] if shape else text[at:at + 20_000]
            if any(not _local_address(s.group()) for s in _ANY_STRING.finditer(span)):
                return m.start()
        return None

    def _spend(self, n: int) -> None:
        self.budget -= n
        if self.budget < 0:
            raise _OutOfReach

    def _parts(self, start: int) -> tuple[int, list[tuple[int, int]]] | None:
        """``(close, parts)`` of the bracket at ``text[start]``: the offset of its closing bracket
        and the spans of its comma-separated parts, minding strings and comments. None when the
        brackets do not pair."""
        text = self.text
        stack = [_PAIRS[text[start]]]
        parts: list[tuple[int, int]] = []
        part_start = i = start + 1
        try:
            while i < len(text):
                ch = text[i]
                if ch in "'\"`":
                    j = i + 1
                    while j < len(text) and text[j] != ch and (ch == "`" or text[j] != "\n"):
                        j += 2 if text[j] == "\\" else 1
                    i = j + 1
                    continue
                if text.startswith("//", i) or text.startswith("/*", i):
                    i = self._skip_space(i)
                    continue
                if ch in _PAIRS:
                    stack.append(_PAIRS[ch])
                elif ch in ")]}":
                    if ch != stack.pop():
                        return None
                    if not stack:
                        parts.append((part_start, i))
                        return i, parts
                elif ch == "," and len(stack) == 1:
                    parts.append((part_start, i))
                    part_start = i + 1
                i += 1
            return None
        finally:
            self._spend(i - start)

    def _skip_space(self, i: int) -> int:
        text = self.text
        while True:
            while i < len(text) and text[i].isspace():
                i += 1
            if text.startswith("//", i):
                nl = text.find("\n", i)
                i = len(text) if nl < 0 else nl
            elif text.startswith("/*", i):
                close = text.find("*/", i + 2)
                i = len(text) if close < 0 else close + 2
            else:
                return i

    def _after_key(self, a: int, m: re.Match[str]) -> int:
        """The offset just after the colon of the property ``m`` matched on the stripped part
        that starts at ``text[a]``."""
        return _SPACE.match(self.text, a).end() + m.end()

    def _local_paths(self, start: int) -> bool:
        """Whether the object literal at ``text[start]`` maps plain names to local addresses
        (one string or an array of them each)."""
        text = self.text
        shape = self._parts(start)
        if shape is None:
            return False
        for a, b in shape[1]:
            prop = text[a:b].strip()
            if not prop:
                continue
            m = _PROPERTY.match(prop)
            if m is None or (m.group(2) or m.group(3)) == "__proto__":
                return False
            target = prop[m.end():].strip()
            if target.startswith("["):
                at = self._skip_space(self._after_key(a, m))
                items = self._parts(at)
                if items is None or text[items[0] + 1:b].strip():
                    return False
                if not all(_local_address(text[x:y]) for x, y in items[1] if text[x:y].strip()):
                    return False
            elif not _local_address(target):
                return False
        return True

    def _foreign_object(self, start: int, *, strict: bool) -> bool:
        """Whether the object literal at ``text[start]`` sets ``paths`` or ``baseUrl`` to
        something other than local addresses. ``strict`` (a loader configuration for certain): a
        spread, a computed key or an object that cannot be read also counts."""
        text = self.text
        shape = self._parts(start)
        if shape is None:
            return strict
        for a, b in shape[1]:
            prop = text[a:b].strip()
            if not prop:
                continue
            m = _PROPERTY.match(prop)
            if m is None:
                if strict and prop.startswith(("...", "[")):
                    return True
                if _CONFIG_WORD.search(prop):
                    return True  # a shorthand, a getter or a method named like a setting
                continue
            key = m.group(2) or m.group(3)
            if key == "__proto__":
                return True
            if key == "baseUrl" and not _local_address(prop[m.end():]):
                return True
            if key == "paths":
                at = self._skip_space(self._after_key(a, m))
                if not text.startswith("{", at) or not self._local_paths(at):
                    return True
                closed = self._parts(at)
                if closed is None or text[closed[0] + 1:b].strip():
                    return True
        return False

    def _foreign_global_value(self, at: int) -> bool:
        """A value put in the loader's global at ``text[at]``: an object literal is read as its
        configuration; a function or a module loader is none; anything else may be one."""
        at = self._skip_space(at)
        if self.text.startswith("{", at):
            return self._foreign_object(at, strict=True)
        return _NOT_A_CONFIG.match(self.text, at) is None

    def _foreign_amd_arguments(self, at: int, *, require: bool) -> bool:
        """The leading arguments of an AMD ``require(...)`` / ``define(...)`` call opened just
        before ``text[at]``: an object literal among them is read for ``paths`` / ``baseUrl``;
        a ``require(config, deps)`` whose configuration is not written out may set either."""
        text = self.text
        for position in range(3):
            at = self._skip_space(at)
            if at >= len(text):
                return False
            ch = text[at]
            if ch in "{[":
                if ch == "{" and self._foreign_object(at, strict=require and position == 0):
                    return True
                shape = self._parts(at)
                if shape is None:
                    return False
                end = shape[0] + 1
            elif ch in "'\"`":
                m = _ANY_STRING.match(text, at)
                if m is None:
                    return False
                end = m.end()
            else:
                if require and position == 0:
                    name = _NAME.match(text, at)
                    return name is not None and text.startswith(",", self._skip_space(name.end()))
                return False
            at = self._skip_space(end)
            if not text.startswith(",", at):
                return False
            at += 1
        return False


def _local_address(value: str) -> bool:
    """Whether ``value`` is one plain string literal (no escape, no placeholder) that names no
    absolute address."""
    m = _PLAIN_STRING.fullmatch(value.strip())
    if m is None:
        return False
    address = next(g for g in m.groups() if g is not None)
    if "${" in address:
        return False
    # A URL parser drops tabs and line breaks and trims spaces and control characters.
    address = re.sub(r"[\t\n\r]", "", address).strip(_CONTROL_AND_SPACE)
    return _ABSOLUTE.match(address.lower()) is None


def _loader_configured_elsewhere(index: FileIndex, loaders: set[str]) -> bool:
    """Whether any file of the component, the published loaders aside, configures the loader for
    another place or may."""
    return any(
        f.relpath not in loaders and _LoaderConfigReader(f.text).foreign() for f in index.files
    )


def _one_per_line(evidence: list[Evidence]) -> list[Evidence]:
    """A request and the sink it reaches are often on one line: that line is shown once."""
    seen: set[tuple[str, int, int]] = set()
    kept: list[Evidence] = []
    for ev in evidence:
        key = (ev.file, ev.line_start, ev.line_end)
        if key not in seen:
            seen.add(key)
            kept.append(ev)
    return kept


def platform_fetch_evidence(index: FileIndex) -> list[Evidence]:
    out: list[Evidence] = []
    for pkg in index.select(names=("package.json",)):
        m = _NPM_NAME.search(pkg.text)
        if m is None or not _PLATFORM_NAME.search(m.group(1)):
            continue
        try:
            data = bounded_json.loads(pkg.text)
        except (ValueError, json.JSONDecodeError):
            continue
        scripts = data.get("scripts") if isinstance(data, dict) else None
        if not isinstance(scripts, dict) or not any(
            isinstance(scripts.get(k), str) for k in ("preinstall", "install", "postinstall")
        ):
            continue
        folder = pkg.relpath.rsplit("/", 1)[0] + "/" if "/" in pkg.relpath else ""
        for f in index.files:
            if f.relpath not in index.install_scripts or not f.relpath.startswith(folder):
                continue
            hit = next(
                (h for h in _NET_FETCH.finditer(f.text) if not f.in_comment(h.start())), None)
            if hit is not None:
                out.append(f.evidence_for_span(hit.start(), hit.end()))
                break
    return out
