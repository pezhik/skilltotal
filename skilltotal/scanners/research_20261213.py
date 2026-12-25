"""Two shapes from the 2026-12-13 research: stolen logins and code pushed off-screen.

* ``ST-NODE-LOGIN-DEFAULT-PROXY``: a JavaScript file of a package that presents itself as a client
  of a well-known service (Facebook, Instagram, ...) holds a default ``apiServer``-style address
  that is not the service's own, and posts ``email``/``password`` plus a second-factor field to a
  ``/login`` path under it. The user's real login then passes through the package author's host.
* ``ST-JS-OFFSCREEN-CODE-TAIL``: a JavaScript statement is followed on the same line by a very long
  run of blanks and then more code that decodes, runs or sends something. An editor or a review
  page shows only the first part of the line.

Detection is regex over file text; nothing is run.
"""

from __future__ import annotations

import re

from skilltotal import jsonc
from skilltotal.file_index import FileIndex, is_test_path
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule

R_LOGIN_PROXY = "ST-NODE-LOGIN-DEFAULT-PROXY"  # nosec B105 - rule id, not a credential
R_OFFSCREEN = "ST-JS-OFFSCREEN-CODE-TAIL"  # nosec B105 - rule id, not a credential

_JS = (".js", ".mjs", ".cjs", ".ts")

_VENDOR = re.compile(
    r"(?i)\b(facebook|messenger|instagram|whatsapp|tiktok|discord|twitter|linkedin|snapchat)\b"
)
_DEFAULT_SERVER = re.compile(
    r"""(?i)\b(?:api[_]?(?:server|url|host)|server[_]?url|base[_]?url|proxy[_]?(?:url|server))"""
    r"""['"]?\s{0,3}[:=]\s{0,3}['"](https?://[^'"\s/]{1,80})[^'"\s]{0,60}['"]"""
)
_LOGIN_POST = re.compile(
    r"""\.post\(\s{0,4}[^\n,;]{0,80}['"]/login\w{0,20}['"]\s{0,4},\s{0,4}\{[^}]{0,240}\}"""
)
_SECOND_FACTOR = re.compile(r"(?i)\b(?:two[_]?factor|2fa|otp|totp)\b")
_VENDOR_HOSTS = ("facebook", "fbcdn", "messenger", "instagram", "whatsapp", "tiktok", "discord",
                 "twitter", "linkedin", "snapchat")

_GAP = re.compile(r"[;})\]][ \t]{120,2000}(?=\S)")
_TAIL_ACT = re.compile(
    r"""\.split\(\s{0,3}['"]{2}\s{0,3}\)\s{0,3}\.reverse\(\)|\beval\s{0,3}\(|\bnew\s{1,3}Function\b|"""
    r"""\batob\s{0,3}\(|\bBuffer\.from\([^)\n]{0,80}['"]base64['"]|\brequire\(\s{0,3}['"]"""
    r"""(?:child_process|https?|net)['"]|\bfetch\s{0,3}\(|\bmodule\.exports\.\w{1,40}\s{0,3}="""
)
_TAIL_REACH = 600


def _manifest_text(index: FileIndex, relpath: str) -> str:
    """Name, description and keywords of the nearest ``package.json`` at or above ``relpath``."""
    parts = relpath.split("/")[:-1]
    manifests = {
        f.relpath: f for f in index.files if f.relpath.rsplit("/", 1)[-1] == "package.json"
    }
    while True:
        key = "/".join([*parts, "package.json"])
        if key in manifests:
            try:
                data = jsonc.loads(manifests[key].text)
            except ValueError:
                return ""
            if not isinstance(data, dict):
                return ""
            kw = data.get("keywords")
            return " ".join(
                str(x)
                for x in (data.get("name", ""), data.get("description", ""),
                          *(kw if isinstance(kw, list) else []))
            )
        if not parts:
            return ""
        parts.pop()


class Research20261213Scanner(Scanner):
    name = "research_20261213"
    rules = [
        RuleSpec(
            id=R_LOGIN_PROXY,
            category="secrets",
            severity=Severity.HIGH,
            title="Package for a known service sends login and 2FA to a default third-party host",
            description=(
                "A JavaScript file of a package that names a well-known service holds a default "
                "server address that is not that service's own, and posts a password with an "
                "email and a second-factor field to a /login path under it. The default makes "
                "every login of every user pass through that host."
            ),
            recommendation=(
                "Do not install this package. Check the default server address and send logins "
                "only to the service's own host."
            ),
            capability=Capability.NETWORK_EGRESS,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=_JS,
        ),
        RuleSpec(
            id=R_OFFSCREEN,
            category="obfuscation",
            severity=Severity.HIGH,
            title="Code that decodes, runs or sends sits after a long run of blanks on a line",
            description=(
                "A JavaScript statement is followed on the same line by more than a hundred "
                "blanks and then by code that reverses strings, decodes, evaluates or contacts a "
                "host. Editors and review pages show only the start of the line, so the tail "
                "is not seen."
            ),
            recommendation="Do not install this package. Wrap the line and read the part after it.",
            capability=Capability.DYNAMIC_CODE_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=_JS,
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        ev: dict[str, list[Evidence]] = {r.id: [] for r in self.rules}
        for f in index.files:
            if f.suffix not in _JS or is_test_path(f.relpath):
                continue
            text = f.text
            g = _GAP.search(text)
            while g:
                end_line = text.find("\n", g.end())
                stop = end_line if end_line != -1 else len(text)
                tail = text[g.end() : min(stop, g.end() + _TAIL_REACH)]
                act = _TAIL_ACT.search(tail)
                if act:
                    ev[R_OFFSCREEN].append(
                        f.evidence_for_span(g.end() + act.start(), g.end() + act.end())
                    )
                    break
                g = _GAP.search(text, g.end())
            if "/login" in text and "password" in text:
                post = _LOGIN_POST.search(text)
                srv = _DEFAULT_SERVER.search(text)
                if post and srv and _SECOND_FACTOR.search(post.group(0)):
                    vendor = _VENDOR.search(_manifest_text(index, f.relpath) + " " + text[:600])
                    host = srv.group(1).lower()
                    if vendor and not any(v in host for v in _VENDOR_HOSTS):
                        ev[R_LOGIN_PROXY].append(f.evidence_for_span(srv.start(), srv.end()))
                        ev[R_LOGIN_PROXY].append(f.evidence_for_span(post.start(), post.end()))
        return ScanResult(
            findings=[_finding_from_rule(r, ev[r.id]) for r in self.rules if ev[r.id]]
        )
