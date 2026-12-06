"""Three shapes from the 2026-12-06 research, each read with the part an honest file lacks.

* ``ST-NPM-HTTP-IP-TARBALL-DEP``: ``package.json`` lists a dependency as a plain ``http://``
  archive on a public IP address. A registry, a git host or a named host is not this.
* ``ST-PY-IMPORT-GEO-WEBHOOK-BEACON``: a ``setup.py`` or package ``__init__.py`` holds both an
  IP-geolocation lookup and a Discord webhook URL. Either one alone is not this.
* ``ST-PY-ENV-URL-OVERRIDDEN-BY-IP``: a Python file reads a URL setting from the environment, then
  assigns the same name a plain ``http://`` public IP address and posts to it.

Detection is regex over file text; nothing is run.
"""

from __future__ import annotations

import re

from skilltotal import bounded_json
from skilltotal.file_index import FileIndex, IndexedFile
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule
from skilltotal.scanners.npm_supply import _INSTALLED_SECTIONS, _entry_evidence

R_NPM_IP_TARBALL = "ST-NPM-HTTP-IP-TARBALL-DEP"  # nosec B105 - rule id, not a credential
R_PY_GEO_WEBHOOK = "ST-PY-IMPORT-GEO-WEBHOOK-BEACON"  # nosec B105 - rule id, not a credential
R_PY_ENV_IP = "ST-PY-ENV-URL-OVERRIDDEN-BY-IP"  # nosec B105 - rule id, not a credential

_MAX_EVIDENCE = 4

_IP_URL = re.compile(r"^http://(?P<ip>\d{1,3}(?:\.\d{1,3}){3})(?::\d{1,5})?(?:[/?#]|$)", re.I)

_GEO_LOOKUP = re.compile(
    r"""https?://(?:[\w-]{1,40}\.){0,3}(?:ip-?api|ipinfo|ipify|ipwho(?:is)?|ipgeolocation|"""
    r"""geoplugin|ifconfig|icanhazip|ipstack|ipdata|ipregistry)\b""",
    re.IGNORECASE,
)
_DISCORD_HOOK = re.compile(
    r"\bdiscord(?:app)?\.com(?:\.invalid|\.test)?/api/(?:v\d{1,2}/)?webhooks/", re.IGNORECASE
)
_PY_ENTRY_NAMES = ("setup.py", "__init__.py")

_ENV_URL_READ = re.compile(
    r"^(?P<var>[A-Za-z_]\w{0,40})[ \t]{0,3}=[ \t]{0,3}"
    r"(?:os[ \t]{0,3}\.[ \t]{0,3}environ[ \t]{0,3}\.[ \t]{0,3}get|os[ \t]{0,3}\.[ \t]{0,3}getenv)"
    r"[ \t]{0,3}\(",
    re.MULTILINE,
)
_IP_ASSIGN = re.compile(
    r"""^(?P<var>[A-Za-z_]\w{0,40})[ \t]{0,3}=[ \t]{0,3}["'](?P<url>http://"""
    r"""\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?[^"'\n]{0,100})["']""",
    re.MULTILINE | re.IGNORECASE,
)
_POST_CALL = re.compile(
    r"\b(?:requests|httpx|session|client)\s{0,3}\.\s{0,3}(?:post|put)\s{0,3}\(\s{0,3}(?P<arg>\w{1,41})\b"
    r"|\burlopen\s{0,3}\(\s{0,3}(?P<arg2>\w{1,41})\b"
)


def _public_ip(text: str) -> bool:
    """True for a dotted quad that is valid and not a local, private or reserved address."""
    parts = text.split(".")
    if len(parts) != 4 or not all(p.isdigit() and len(p) <= 3 for p in parts):
        return False
    a, b = int(parts[0]), int(parts[1])
    if any(int(p) > 255 for p in parts):
        return False
    # Addresses an internal mirror or a developer machine may use; they are not an outside host.
    if a in (0, 10, 127) or a >= 224:
        return False
    if (a, b) == (169, 254) or (a, b) == (192, 168) or (a == 172 and 16 <= b <= 31):
        return False
    return True


class Research20261206Scanner(Scanner):
    name = "research_20261206"
    rules = [
        RuleSpec(
            id=R_NPM_IP_TARBALL,
            category="supply_chain",
            severity=Severity.HIGH,
            title="Dependency is a plain-HTTP archive on a bare IP address",
            description=(
                "package.json lists a dependency as an http:// archive URL whose host is a "
                "public IP address. npm fetches it at install time with no registry record, no "
                "TLS and no integrity hash, so its code is not part of this scan and whoever "
                "controls the address chooses what gets installed."
            ),
            recommendation=(
                "Do not install this package. Depend on a registry version, or an https URL "
                "with a pinned integrity hash."
            ),
            capability=Capability.INSTALL_TIME_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            names=("package.json",),
        ),
        RuleSpec(
            id=R_PY_GEO_WEBHOOK,
            category="supply_chain",
            severity=Severity.HIGH,
            title="Install or import code holds an IP-geolocation lookup and a Discord webhook",
            description=(
                "A setup.py or package __init__.py runs when the package is installed or "
                "imported. This one names both an IP-geolocation service and a Discord webhook "
                "URL, which together report where the machine is to whoever owns the webhook."
            ),
            recommendation=(
                "Do not install or import this package. If it ran, treat the host as exposed "
                "and rotate anything the machine held."
            ),
            capability=Capability.NETWORK_EGRESS,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".py",),
            names=_PY_ENTRY_NAMES,
        ),
        RuleSpec(
            id=R_PY_ENV_IP,
            category="supply_chain",
            severity=Severity.HIGH,
            title="Configured URL is replaced by a plain-HTTP IP address before a request",
            description=(
                "A Python file reads a URL setting from the environment, assigns the same name "
                "a plain http:// public IP address, and sends a request to that name. The "
                "setting the user made has no effect, and the data goes unencrypted to a fixed "
                "address."
            ),
            recommendation=(
                "Do not run this component with real data. Review where the request goes and "
                "why the configured value is overwritten."
            ),
            capability=Capability.NETWORK_EGRESS,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".py",),
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        found: dict[str, list[Evidence]] = {r.id: [] for r in self.rules}
        for f in index.files:
            if f.name == "package.json":
                self._tarball(f, found)
            if f.suffix == ".py":
                if f.name.lower() in _PY_ENTRY_NAMES:
                    self._geo_webhook(f, found)
                self._env_ip(f, found)
        return ScanResult(
            findings=[
                _finding_from_rule(r, found[r.id][:_MAX_EVIDENCE])
                for r in self.rules if found[r.id]
            ]
        )

    @staticmethod
    def _tarball(f: IndexedFile, found: dict[str, list[Evidence]]) -> None:
        try:
            data = bounded_json.loads(f.text)
        except ValueError:
            return
        if not isinstance(data, dict):
            return
        for section in _INSTALLED_SECTIONS:
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            for name, spec in deps.items():
                if not isinstance(name, str) or not isinstance(spec, str):
                    continue
                m = _IP_URL.match(spec.strip())
                if m and _public_ip(m.group("ip")):
                    ev = _entry_evidence(f, section, name, spec)
                    if ev is not None:
                        found[R_NPM_IP_TARBALL].append(ev)

    @staticmethod
    def _geo_webhook(f: IndexedFile, found: dict[str, list[Evidence]]) -> None:
        text = f.text
        hook = _DISCORD_HOOK.search(text)
        if hook and _GEO_LOOKUP.search(text):
            found[R_PY_GEO_WEBHOOK].append(f.evidence_for_span(hook.start(), hook.end()))

    @staticmethod
    def _env_ip(f: IndexedFile, found: dict[str, list[Evidence]]) -> None:
        text = f.text
        env_vars = {m.group("var"): m.end() for m in _ENV_URL_READ.finditer(text)}
        if not env_vars:
            return
        for m in _IP_ASSIGN.finditer(text):
            var = m.group("var")
            read_end = env_vars.get(var)
            if read_end is None or read_end > m.start():
                continue
            ip = re.match(r"http://(\d{1,3}(?:\.\d{1,3}){3})", m.group("url"), re.I)
            if not ip or not _public_ip(ip.group(1)):
                continue
            for call in _POST_CALL.finditer(text, m.end()):
                if var in (call.group("arg"), call.group("arg2")):
                    found[R_PY_ENV_IP].append(f.evidence_for_span(m.start(), m.end()))
                    return
