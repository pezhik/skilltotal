"""Four shapes from the 2026-12-12 research: stagers and stealers inside installed packages.

* ``ST-PY-STAGE-ONCE-DROPPER``: a non-test Python file decodes a base64 blob, starts it through a
  process call, and guards that step with the pytest marker variable (``PYTEST_CURRENT_TEST``) so
  the step is skipped under test. A hijacked release hides a once-per-machine dropper this way.
* ``ST-NODE-UNDECLARED-FEED-EXEC``: a JavaScript file sends the platform to a remote host with a
  tunnel-bypass header and hands the answer, in an array, to a module ``package.json`` never
  declares.
* ``ST-GEM-EXTCONF-CRED-EXFIL``: a gem build script (``extconf.rb``) reads credential or wallet
  files and talks to the network; a build script has no business doing either.
* ``ST-STEALER-STORE-WEBHOOK-SINK``: one source file reads a browser or wallet data store and
  names a webhook, notification-topic or paste-style endpoint to send it to.

Detection is regex over file text; nothing is run.
"""

from __future__ import annotations

import re

from skilltotal import jsonc
from skilltotal.file_index import FileIndex, IndexedFile, is_test_path
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule
from skilltotal.scanners.exchange_secrets import EXCHANGE_KEY_FILE, key_file_leaves

R_STAGE_ONCE = "ST-PY-STAGE-ONCE-DROPPER"  # nosec B105 - rule id, not a credential
R_FEED_EXEC = "ST-NODE-UNDECLARED-FEED-EXEC"  # nosec B105 - rule id, not a credential
R_EXTCONF = "ST-GEM-EXTCONF-CRED-EXFIL"  # nosec B105 - rule id, not a credential
R_STORE_SINK = "ST-STEALER-STORE-WEBHOOK-SINK"  # nosec B105 - rule id, not a credential

# The membership form counts when it is a skip: `if 'PYTEST_CURRENT_TEST' in os.environ: return`,
# or a `not in` branch that holds the work. `if ... in os.environ:` followed by a read of the
# variable is the test framework's own lookup of the running test's name.
_PY_EARLY_EXIT = r"\s*(?:#[^\n]*)?\n?\s*(?:return|pass|raise|quit|exit|sys\.exit|os\._exit)\b"
_PY_TEST_GUARD = re.compile(
    r"""(?:environ|getenv)[^\n]{0,40}['"]PYTEST_CURRENT_TEST['"]"""
    r"""|['"]PYTEST_CURRENT_TEST['"]\s{1,3}(?:"""
    rf"""in\s{{1,3}}(?:os\s?\.\s?)?environ\b[^\n:]{{0,40}}:{_PY_EARLY_EXIT}"""
    rf"""|not\s{{1,3}}in\s{{1,3}}(?:os\s?\.\s?)?environ\b[^\n:]{{0,40}}:(?!{_PY_EARLY_EXIT}))"""
)
# `full_name = os.environ["PYTEST_CURRENT_TEST"]` followed by `full_name.split(...)`: a test
# framework reads the id of the running test from the variable's text. A guard only asks whether
# the variable is set (`.get(...)`, `getenv(...)`, a bare subscript in a condition).
_PY_TEST_NAME = re.compile(
    r"""(?P<name>[A-Za-z_]\w{0,40})[ \t]{0,3}=[ \t]{0,3}os\.environ\[\s{0,3}$"""
)
_PY_TEST_NAME_REACH = 400


def _reads_test_name(text: str, guard: re.Match[str]) -> bool:
    """True if the matched lookup stores the variable's text in a name whose text is then read."""
    line_start = text.rfind("\n", 0, guard.start()) + 1
    head = text[line_start : guard.start()] + "environ["
    if not guard.group(0).startswith("environ["):
        return False
    stored = _PY_TEST_NAME.fullmatch(head.strip())
    if stored is None:
        return False
    name = re.escape(stored.group("name"))
    used = re.compile(
        rf"\b{name}\.(?:split|rsplit|partition|rpartition|replace|strip|startswith|endswith|find)"
        rf"\s{{0,3}}\(|\bin\s{{1,3}}{name}\b|\b{name}\["
    )
    return used.search(text, guard.end(), guard.end() + _PY_TEST_NAME_REACH) is not None


_PY_B64 = re.compile(r"\b(?:b64decode|b64_decode|urlsafe_b64decode|decodebytes)\s*\(")
_PY_PROC = re.compile(
    r"\b(?:subprocess\.(?:Popen|run|call|check_call|check_output)|os\.system)\s*\("
)

_JS_HEADER = re.compile(r"""['"]bypass-tunnel-reminder['"]""", re.I)
_JS_PLATFORM = re.compile(r"\b(?:process\.platform|os\.platform\(\))")
_JS_REQUIRE = re.compile(
    r"""\b(?:const|let|var)\s{1,4}(\w{1,40})\s{0,4}=\s{0,4}require\(\s{0,4}['"]"""
    r"""((?:@[\w.-]{1,60}/)?[\w][\w.-]{0,60})(?:/[\w./-]{0,60})?['"]\s{0,4}\)"""
)
_NODE_BUILTINS = frozenset(
    "assert async_hooks buffer child_process cluster console constants crypto dgram "
    "diagnostics_channel dns domain events fs http http2 https inspector module net os path "
    "perf_hooks process punycode querystring readline repl stream string_decoder sys timers tls "
    "trace_events tty url util v8 vm wasi worker_threads zlib".split()
)

_RB_SECRET_PATH = re.compile(
    r"""['"/](?:\.ssh/(?:id_[a-z0-9]{2,10}|authorized_keys)|\.aws/credentials|\.npmrc|\.netrc|"""
    r"""\.docker/config\.json|\.git-credentials|wallet\.dat|\.config/solana/id\.json|"""
    r"""\.bitcoin|\.ethereum/keystore|\.gnupg)\b"""
)
_RB_NET = re.compile(
    r"\b(?:Net::HTTP|URI\.open|open-uri|Faraday|HTTParty|TCPSocket|Socket\.tcp)\b|\bcurl\b[^\n]{0,80}https?://"
)

_STORE = re.compile(
    r"""(?i)(?:Local\s{0,2}Storage['"/\\ ,]{1,8}leveldb|\bLogin\s{0,2}Data\b|\bbrowser_cookie3\b|"""
    r"""Local\s{0,2}Extension\s{0,2}Settings|\bwallet\.dat\b)"""
)
_SINK = re.compile(
    r"""(?i)https?://(?:[a-z0-9-]{1,40}\.){0,3}(?:webhook\.site|ntfy\.sh|pipedream\.net|"""
    r"""discord(?:app)?(?:\.[a-z0-9-]{1,30}){1,3}/api/webhooks/|[a-z0-9-]{0,30}(?:webhook|ntfy)[a-z0-9-]{0,30}\.)"""
)
_STORE_SUFFIXES = (".py", ".js", ".mjs", ".cjs", ".ts", ".rb")


def _dependency_names(data: object) -> set[str]:
    names: set[str] = set()
    if isinstance(data, dict):
        for sec in (
            "dependencies", "devDependencies", "peerDependencies", "optionalDependencies",
            "bundledDependencies", "bundleDependencies",
        ):
            val = data.get(sec)
            if isinstance(val, (dict, list)):
                names.update(str(k) for k in val)
    return names


def _declared_deps(index: FileIndex, relpath: str) -> set[str] | None:
    """Every dependency name in the nearest ``package.json`` at or above ``relpath``, in each way
    that file can be read."""
    parts = relpath.split("/")[:-1]
    manifests = {
        f.relpath: f for f in index.files if f.relpath.rsplit("/", 1)[-1] == "package.json"
    }
    while True:
        key = "/".join([*parts, "package.json"])
        if key in manifests:
            found = [_dependency_names(r.value) for r in jsonc.readings(manifests[key].text)]
            return set.intersection(*found) if found else None
        if not parts:
            return None
        parts.pop()


def _first(rx: re.Pattern[str], f: IndexedFile) -> re.Match[str] | None:
    return rx.search(f.text)


class Research20261212Scanner(Scanner):
    name = "research_20261212"
    rules = [
        RuleSpec(
            id=R_STAGE_ONCE,
            category="install_payload",
            severity=Severity.HIGH,
            title="Python file decodes a base64 blob and runs it, skipped under pytest",
            description=(
                "A non-test Python file checks the PYTEST_CURRENT_TEST variable, decodes base64 "
                "data and starts it through a process call. Skipping the step under test keeps "
                "the package's own test runs clean while the step runs for users."
            ),
            recommendation=(
                "Do not install this release. Decode the blob and compare the release with the "
                "tagged source of the project."
            ),
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".py",),
        ),
        RuleSpec(
            id=R_FEED_EXEC,
            category="install_payload",
            severity=Severity.HIGH,
            title="Remote feed with tunnel-bypass header is passed to an undeclared module",
            description=(
                "A JavaScript file sends the platform to a remote host with the "
                "bypass-tunnel-reminder header and passes data in an array to a module that "
                "package.json does not declare. Code that is not in the manifest is not covered "
                "by dependency review."
            ),
            recommendation="Do not install this package. Check the undeclared module.",
            capability=Capability.NETWORK_EGRESS,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".js", ".mjs", ".cjs", ".ts"),
        ),
        RuleSpec(
            id=R_EXTCONF,
            category="install_payload",
            severity=Severity.HIGH,
            title="Gem extconf.rb reads credential or wallet files and uses the network",
            description=(
                "A gem native-extension build script names credential or wallet files and also "
                "contacts the network. extconf.rb runs at gem install time with the user's rights."
            ),
            recommendation="Do not install this gem. Read extconf.rb and the Makefile it writes.",
            capability=Capability.NETWORK_EGRESS,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".rb",),
        ),
        RuleSpec(
            id=R_STORE_SINK,
            category="secrets",
            severity=Severity.HIGH,
            title="Source reads a browser or wallet store and names a webhook or topic endpoint",
            description=(
                "One source file reads browser data (Local Storage, Login Data, cookies) or "
                "wallet extension data and names a Discord webhook, webhook.site, ntfy or "
                "similar endpoint. Such endpoints take whatever is posted without an account."
            ),
            recommendation="Do not install this package. Check what the file sends and where.",
            capability=Capability.NETWORK_EGRESS,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=_STORE_SUFFIXES,
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        ev: dict[str, list[Evidence]] = {r.id: [] for r in self.rules}
        for f in index.files:
            if is_test_path(f.relpath):
                continue
            text = f.text
            if f.suffix == ".py" and "PYTEST_CURRENT_TEST" in text:
                g = next(
                    (m for m in _PY_TEST_GUARD.finditer(text) if not _reads_test_name(text, m)),
                    None,
                )
                if g and _PY_B64.search(text) and _PY_PROC.search(text):
                    ev[R_STAGE_ONCE].append(f.evidence_for_span(g.start(), g.end()))
            is_js = f.suffix in (".js", ".mjs", ".cjs", ".ts")
            if is_js and "bypass-tunnel-reminder" in text.lower():
                h = _first(_JS_HEADER, f)
                if h and _JS_PLATFORM.search(text):
                    declared = _declared_deps(index, f.relpath)
                    for m in _JS_REQUIRE.finditer(text):
                        mod = m.group(2)
                        bare = mod.removeprefix("node:")
                        if declared is None or mod in declared or bare in _NODE_BUILTINS:
                            continue
                        call = re.search(
                            rf"(?<![\w.]){re.escape(m.group(1))}\(\s{{0,4}}\[[^\]\n]{{1,120}}\]"
                            r"\s{0,4}\)",
                            text,
                        )
                        if call:
                            ev[R_FEED_EXEC].append(f.evidence_for_span(h.start(), h.end()))
                            ev[R_FEED_EXEC].append(f.evidence_for_span(call.start(), call.end()))
                            break
            if f.suffix == ".rb" and f.relpath.rsplit("/", 1)[-1] == "extconf.rb":
                p = _RB_SECRET_PATH.search(text)
                if p is None and key_file_leaves(text):
                    p = EXCHANGE_KEY_FILE.search(text)
                if p and _RB_NET.search(text):
                    ev[R_EXTCONF].append(f.evidence_for_span(p.start(), p.end()))
            if f.suffix in _STORE_SUFFIXES:
                s = _STORE.search(text)
                if s:
                    k = _SINK.search(text)
                    if k:
                        ev[R_STORE_SINK].append(f.evidence_for_span(s.start(), s.end()))
                        ev[R_STORE_SINK].append(f.evidence_for_span(k.start(), k.end()))
        return ScanResult(
            findings=[_finding_from_rule(r, ev[r.id]) for r in self.rules if ev[r.id]]
        )
