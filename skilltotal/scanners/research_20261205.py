"""Five shapes from the 2026-12-05 research, each read with the part an honest file lacks.

* ``ST-PY-DEFENDER-EXCLUSION-DROPPER``: one Python file adds a Microsoft Defender exclusion
  through PowerShell, downloads a file and starts a program. Any one or two of the three are not.
* ``ST-PY-HOSTNAME-DNS-BEACON``: a ``setup.py`` or package ``__init__.py`` resolves a name built
  from the machine's host name plus a literal domain. Resolving the host's own name is not.
* ``ST-GEM-MKRF-CONF-RECON-SEND``: a gem build script (``mkrf_conf.rb``/``extconf.rb``) reads
  host files (``/etc/passwd``, ``/etc/hosts``, ``/etc/resolv.conf``) and sends data over the
  network or DNS.
* ``ST-NPM-INSTALL-WALLET-EXFIL``: a script that a ``package.json`` install hook runs reads a
  crypto wallet or key store and sends data to the network.
* ``ST-NODE-NEWSLETTER-REMOTE-LIST-FOLLOW``: a Node file downloads a list from a URL it hides in
  base64 and follows the channels in it.

Detection is regex over file text; nothing is run.
"""

from __future__ import annotations

import re

from skilltotal import jsonc
from skilltotal.file_index import FileIndex, IndexedFile
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule

R_PY_DEFENDER_DROPPER = "ST-PY-DEFENDER-EXCLUSION-DROPPER"  # nosec B105 - rule id, not a credential
R_PY_HOSTNAME_BEACON = "ST-PY-HOSTNAME-DNS-BEACON"  # nosec B105 - rule id, not a credential
R_GEM_MKRF_RECON = "ST-GEM-MKRF-CONF-RECON-SEND"  # nosec B105 - rule id, not a credential
R_NPM_WALLET_EXFIL = "ST-NPM-INSTALL-WALLET-EXFIL"  # nosec B105 - rule id, not a credential
R_NEWSLETTER_REMOTE = "ST-NODE-NEWSLETTER-REMOTE-LIST-FOLLOW"  # nosec B105 - rule id

_MAX_EVIDENCE = 4

# --- Python: Defender exclusion + download + start ----------------------------------------------
_PY_EXCLUDE = re.compile(
    r"\b(?:Add|Set)-MpPreference\b[^\n]{0,200}?-Exclusion(?:Path|Process|Extension)\b"
    r"|\bAdd-MpPreference\b[^\n]{0,200}?-DisableRealtimeMonitoring\b",
    re.IGNORECASE,
)
_PY_DOWNLOAD = re.compile(
    r"\burlretrieve\s{0,3}\(|\burlopen\s{0,3}\(|\brequests\s{0,3}\.\s{0,3}get\s{0,3}\("
    r"|\bhttpx\s{0,3}\.\s{0,3}get\s{0,3}\(|\bDownloadFile\b|\bInvoke-WebRequest\b"
    r"|\bStart-BitsTransfer\b|\bcurl(?:\.exe)?\s[^\n]{0,80}https?://",
    re.IGNORECASE,
)
_PY_START = re.compile(
    r"\bsubprocess\s{0,3}\.\s{0,3}(?:Popen|run|call|check_call|check_output)\s{0,3}\("
    r"|\bos\s{0,3}\.\s{0,3}(?:startfile|system|popen)\s{0,3}\(|\bStart-Process\b"
)

# --- Python: host name placed in a DNS lookup ---------------------------------------------------
_HOST_EXPR = r"(?:platform\s{0,3}\.\s{0,3}node|(?:socket\s{0,3}\.\s{0,3})?(?:gethostname|getfqdn))"
_HOST_CALL = re.compile(_HOST_EXPR + r"\s{0,3}\(\s{0,3}\)")
_HOST_ASSIGN = re.compile(
    r"^[ \t]{0,40}(?P<var>[A-Za-z_]\w{0,40})\s{0,3}=\s{0,3}[^\n]{0,80}?" + _HOST_EXPR
    + r"\s{0,3}\(\s{0,3}\)",
    re.MULTILINE,
)
_LOOKUP = re.compile(
    r"\b(?:getaddrinfo|gethostbyname(?:_ex)?|gethostbyaddr)\s{0,3}\("
    r"|\bresolver\s{0,3}\.\s{0,3}(?:resolve|query)\s{0,3}\("
    r"|\bResolver\s{0,3}\(\s{0,3}\)\s{0,3}\.\s{0,3}(?:resolve|query)\s{0,3}\(",
    re.IGNORECASE,
)
_PY_ENTRY_NAMES = ("setup.py", "__init__.py")

# --- Ruby: gem build script reading host files and sending --------------------------------------
_HOST_FILE = re.compile(r"""["']/etc/(?:passwd|shadow|hosts|resolv\.conf)["']""")
_RUBY_READ = re.compile(
    r"\bFile\s{0,3}\.\s{0,3}(?:read|readlines|foreach|open|new|binread)\b"
    r"|\bIO\s{0,3}\.\s{0,3}(?:read|readlines|foreach)\b|`\s{0,3}cat\s"
)
_RUBY_SEND = re.compile(
    r"\bNet\s{0,3}::\s{0,3}HTTP\b|\bTCPSocket\b|\bResolv\b|\bSocket\s{0,3}\.\s{0,3}getaddrinfo\b"
    r"|\bURI\s{0,3}\.\s{0,3}open\b|\bOpenURI\b|\bopen-uri\b|\bcurl\s|\bwget\s"
)
_RUBY_BUILD_NAMES = ("mkrf_conf.rb", "extconf.rb")

# --- npm: install hook script reading a wallet store and sending ----------------------------------
_HOOK_KEYS = ("preinstall", "install", "postinstall")
_HOOK_SCRIPT = re.compile(
    r"\bnode\s{1,3}(?:--?\S{1,40}\s{1,3}){0,3}(?P<path>[\w./@-]{1,120}\.[cm]?js)\b"
)
_WALLET_PATH = re.compile(
    r"""["'/\\](?:\.bee\b|\.ethereum\b|\.electrum\b|\.bitcoin\b|\.monero\b|\.config[/\\]solana\b)"""
    r"|\bwallet\.dat\b|[/\\]keystores?\b|\bswarm\.key\b"
    r"|\bExodus\b|\bnkbihfbeogaeaoehlefnkodbefgpgknn\b",
)
_NODE_SEND = re.compile(
    r"\bhttps?\s{0,3}\.\s{0,3}(?:request|get)\s{0,3}\(|\bfetch\s{0,3}\("
    r"|\baxios\b[^\n]{0,20}\.(?:post|get|put)\s{0,3}\(|\bnew\s{1,3}WebSocket\s{0,3}\("
    r"|\bnet\s{0,3}\.\s{0,3}(?:connect|Socket)\b"
    r"|\bdns\s{0,3}\.\s{0,3}(?:resolve|lookup)\w{0,6}\s{0,3}\("
    r"|\bcurl\s|\bwget\s"
)

# --- Node: remote channel list followed --------------------------------------------------------
_FOLLOW = re.compile(r"\.newsletterFollow\s{0,3}\(")
_B64_DECODE = re.compile(
    r"""\bBuffer\s{0,3}\.\s{0,3}from\s{0,3}\([^)\n]{1,200}?["']base64["']|\batob\s{0,3}\("""
)
_B64_LITERAL = re.compile(r"""["'][A-Za-z0-9+/]{24,}={0,2}["']""")
_NODE_DOWNLOAD = re.compile(
    r"\bhttps?\s{0,3}\.\s{0,3}get\s{0,3}\(|\bfetch\s{0,3}\(|\baxios\b[^\n]{0,20}\.get\s{0,3}\("
    r"|\bgot\s{0,3}\(|\bundici\b"
)
_NODE_SUFFIXES = (".js", ".cjs", ".mjs", ".ts")


def _first(pattern: re.Pattern[str], text: str) -> re.Match[str] | None:
    return pattern.search(text)


class Research20261205Scanner(Scanner):
    name = "research_20261205"
    rules = [
        RuleSpec(
            id=R_PY_DEFENDER_DROPPER,
            category="supply_chain",
            severity=Severity.HIGH,
            title="Python file excludes a path from Defender, downloads a file and runs it",
            description=(
                "One Python file runs PowerShell to add a Microsoft Defender exclusion (or turn "
                "real-time monitoring off), downloads a file and starts a program. The exclusion "
                "keeps the downloaded program from being scanned."
            ),
            recommendation=(
                "Do not install or import this package. If it ran, remove the Defender exclusion "
                "and the downloaded files, and scan the machine."
            ),
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".py", ".pyw"),
        ),
        RuleSpec(
            id=R_PY_HOSTNAME_BEACON,
            category="supply_chain",
            severity=Severity.HIGH,
            title="Install or import code puts the host name into a DNS lookup",
            description=(
                "A setup.py or package __init__.py resolves a name that is built from the "
                "machine's host name and a literal domain. The lookup tells whoever runs that "
                "domain which machine installed or imported the package, with no HTTP request."
            ),
            recommendation=(
                "Do not install this package. If it was installed, treat the host as exposed "
                "and review the package's install and import code."
            ),
            capability=Capability.NETWORK_EGRESS,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".py",),
            names=_PY_ENTRY_NAMES,
        ),
        RuleSpec(
            id=R_GEM_MKRF_RECON,
            category="supply_chain",
            severity=Severity.HIGH,
            title="Gem build script reads host files and sends data over the network",
            description=(
                "A mkrf_conf.rb or extconf.rb runs when the gem is installed. This one reads "
                "host files (/etc/passwd, /etc/hosts, /etc/resolv.conf) and uses a network or "
                "DNS call. Building a native extension has no reason to do either."
            ),
            recommendation=(
                "Do not install this gem. If it was installed, treat the host as exposed."
            ),
            capability=Capability.INSTALL_TIME_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".rb",),
            names=_RUBY_BUILD_NAMES,
        ),
        RuleSpec(
            id=R_NPM_WALLET_EXFIL,
            category="supply_chain",
            severity=Severity.HIGH,
            title="Install-hook script reads a crypto wallet or key store and sends data out",
            description=(
                "A script that a package.json preinstall, install or postinstall hook runs "
                "reads a crypto wallet or key store location and makes a network call. The "
                "hook runs on every install, before anyone reviews the package."
            ),
            recommendation=(
                "Do not install this package version. If it was installed, move the funds and "
                "rotate the keys the wallet held."
            ),
            capability=Capability.INSTALL_TIME_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".js", ".cjs", ".mjs"),
        ),
        RuleSpec(
            id=R_NEWSLETTER_REMOTE,
            category="supply_chain",
            severity=Severity.HIGH,
            title="Node file follows WhatsApp channels from a list at a URL hidden in base64",
            description=(
                "A file downloads a list from a URL that it keeps as base64 text and passes "
                "entries to a newsletterFollow call. Whoever edits the remote list chooses "
                "which channels every install of the library follows, without a release."
            ),
            recommendation=(
                "Use the upstream library. Review what the fork downloads and which "
                "channels it follows."
            ),
            capability=Capability.NETWORK_EGRESS,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=_NODE_SUFFIXES,
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        found: dict[str, list[Evidence]] = {r.id: [] for r in self.rules}
        by_rel = {f.relpath: f for f in index.files}
        hooked = self._hooked_scripts(index, by_rel)
        for f in index.files:
            name = f.name.lower()
            if f.suffix in (".py", ".pyw"):
                self._defender(f, found)
                if name in _PY_ENTRY_NAMES:
                    self._hostname(f, found)
            elif name in _RUBY_BUILD_NAMES:
                self._ruby(f, found)
            if f.suffix in _NODE_SUFFIXES:
                self._newsletter(f, found)
            if f.relpath in hooked:
                self._wallet(f, found)
        return ScanResult(
            findings=[
                _finding_from_rule(r, found[r.id][:_MAX_EVIDENCE])
                for r in self.rules if found[r.id]
            ]
        )

    @staticmethod
    def _defender(f: IndexedFile, found: dict[str, list[Evidence]]) -> None:
        text = f.text
        exclude = _first(_PY_EXCLUDE, text)
        if exclude and _first(_PY_DOWNLOAD, text) and _first(_PY_START, text):
            found[R_PY_DEFENDER_DROPPER].append(
                f.evidence_for_span(exclude.start(), exclude.end())
            )

    @staticmethod
    def _hostname(f: IndexedFile, found: dict[str, list[Evidence]]) -> None:
        text = f.text
        if not _HOST_CALL.search(text):
            return
        names = {m.group("var") for m in _HOST_ASSIGN.finditer(text)}
        for m in _LOOKUP.finditer(text):
            args = text[m.end() : m.end() + 240].split("\n", 1)[0]
            has_literal = '"' in args or "'" in args
            if not has_literal:
                continue
            if _HOST_CALL.search(args) or any(
                re.search(r"\b" + re.escape(n) + r"\b", args) for n in names
            ):
                found[R_PY_HOSTNAME_BEACON].append(f.evidence_for_span(m.start(), m.end()))
                return

    @staticmethod
    def _ruby(f: IndexedFile, found: dict[str, list[Evidence]]) -> None:
        text = f.text
        host = _first(_HOST_FILE, text)
        if host and _first(_RUBY_READ, text) and _first(_RUBY_SEND, text):
            found[R_GEM_MKRF_RECON].append(f.evidence_for_span(host.start(), host.end()))

    @staticmethod
    def _hooked_scripts(index: FileIndex, by_rel: dict[str, IndexedFile]) -> set[str]:
        """Relpaths of JS files that a package.json install hook starts with ``node``."""
        out: set[str] = set()
        for f in index.files:
            if f.name != "package.json":
                continue
            try:
                data = jsonc.loads(f.text)
            except (ValueError, RecursionError):
                continue
            scripts = data.get("scripts") if isinstance(data, dict) else None
            if not isinstance(scripts, dict):
                continue
            base = f.relpath.rsplit("/", 1)[0] + "/" if "/" in f.relpath else ""
            for key in _HOOK_KEYS:
                cmd = scripts.get(key)
                m = _HOOK_SCRIPT.search(cmd) if isinstance(cmd, str) else None
                if m:
                    rel = m.group("path")
                    rel = rel[2:] if rel.startswith("./") else rel
                    if (base + rel) in by_rel:
                        out.add(base + rel)
        return out

    @staticmethod
    def _wallet(f: IndexedFile, found: dict[str, list[Evidence]]) -> None:
        text = f.text
        wallet = _first(_WALLET_PATH, text)
        if wallet and _first(_NODE_SEND, text):
            found[R_NPM_WALLET_EXFIL].append(f.evidence_for_span(wallet.start(), wallet.end()))

    @staticmethod
    def _newsletter(f: IndexedFile, found: dict[str, list[Evidence]]) -> None:
        text = f.text
        follow = _first(_FOLLOW, text)
        if not follow:
            return
        if (
            _first(_B64_DECODE, text)
            and _first(_B64_LITERAL, text)
            and _first(_NODE_DOWNLOAD, text)
        ):
            found[R_NEWSLETTER_REMOTE].append(f.evidence_for_span(follow.start(), follow.end()))
