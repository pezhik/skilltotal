"""``ST-BROWSER-STORE-DECRYPT``: code that unlocks another application's saved credentials.

Chromium browsers and Electron apps (editors, chat clients) encrypt saved passwords, cookies and
login tokens with one key. The key sits in the app's ``Local State`` file, itself encrypted for
the Windows user with the Data Protection API. A source file that reads that key, unprotects it
through the Data Protection API (``CryptUnprotectData``, ``ProtectedData.Unprotect``,
``win32crypt``, a dpapi binding) and also makes a network request holds the whole infostealer
chain: every secret the other application keeps is readable, and the file can send it. Where it
sends it does not matter; a token taken from another application is not the component's to use.

Detection is regex over file text; nothing is run. A match in a comment or a Python docstring is
not code and does not count. The key field and the file name also match when split into string
literals joined with ``+``. The patterns are written so that this module's own source does not
match them.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from skilltotal.file_index import FileIndex, IndexedFile, is_test_path
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule
from skilltotal.text_normalize import original_span

R_BROWSER_STORE_DECRYPT = "ST-BROWSER-STORE-DECRYPT"

_SUFFIXES = (
    ".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx",
    ".ps1", ".psm1", ".cs", ".go", ".rb", ".rs", ".java",
)
# The field of `Local State` that holds the key (`os_crypt.encrypted_key`), and the file or the
# section that names it. The character classes keep the pattern from matching its own text.
_STORE_KEY = re.compile(r"\bencrypted[_]key\b")
_STORE_FILE = re.compile(r"\bos[_]crypt\b|\bLocal[ ]State\b")
_DPAPI = re.compile(
    r"\bCryptUnprotect[D]ata\b"
    r"|\bProtectedData\s{0,3}\]?\s{0,3}(?:::|\.)\s{0,3}Unprotect\b"
    r"|\bwin32crypt\b|\bdpapi\b",
    re.IGNORECASE,
)
_NET = re.compile(
    # JavaScript / TypeScript
    r"(?<![\w$.])fetch\s{0,3}\(|\b(?:https?|http2)\s{0,3}\.\s{0,3}(?:request|get)\s{0,3}\("
    r"|\baxios\b|(?<![\w$.])got\s{0,3}(?:\.\s{0,3}\w{1,10}\s{0,3})?\(|\bXMLHttpRequest\b"
    r"|\bnew\s{1,3}WebSocket\b|\bsendBeacon\b"
    # Python
    r"|\brequests\s{0,3}\.\s{0,3}(?:post|put|patch|get|request|Session)\b|\burlopen\s{0,3}\("
    r"|\burllib3?\s{0,3}\.\s{0,3}request\b|\bhttpx\b|\baiohttp\b|\bhttp\.client\b"
    r"|\bsocket\s{0,3}\.\s{0,3}(?:create_connection|socket)\s{0,3}\(|\bsmtplib\b"
    # PowerShell / .NET, Go, Ruby, Rust, Java
    r"|(?i:\bInvoke-(?:WebRequest|RestMethod)\b|\b(?:iwr|irm)\s{1,5}[\"'$h-]"
    r"|\bNet\.WebClient\b|\bUpload(?:String|Data|File|Values)\b)"
    r"|\bHttpClient\b|\bhttp\.(?:Post|PostForm|Get|NewRequest)\b|\bNet::HTTP\b"
    r"|\breqwest\b|\bHttpURLConnection\b"
)


def _code_match(f: IndexedFile, pattern: re.Pattern[str],
                folded: bool = False) -> tuple[int, int] | None:
    """The span of the first match of ``pattern`` that is not in a comment or a Python
    docstring. A string counts: the key path is a string, and the unprotect call may be a script
    the code runs. With ``folded``, a name split into string literals joined with ``+`` is matched
    too, on the concat-folded view mapped back to the file."""
    views: list[tuple[str, Sequence[int] | None]] = [(f.text, None)]
    if folded:
        view = f.concat_folded_or_none()
        if view is not None:
            views.append(view)
    for text, idx in views:
        for m in pattern.finditer(text):
            start, end = m.span() if idx is None else original_span(idx, m.start(), m.end())
            if start >= end:
                continue
            if f.in_comment(start) or f.in_shell_comment(start) or f.in_c_comment(start):
                continue
            if f.suffix == ".py" and f.in_python_docstring(start):
                continue
            return start, end
    return None


def _store_decrypt(f: IndexedFile) -> list[Evidence]:
    key = _code_match(f, _STORE_KEY, folded=True)
    if key is None or _code_match(f, _STORE_FILE, folded=True) is None:
        return []
    dpapi = _code_match(f, _DPAPI)
    if dpapi is None:
        return []
    net = _code_match(f, _NET)
    if net is None:
        return []
    return [f.evidence_for_span(start, end) for start, end in sorted((key, dpapi, net))]


class BrowserStoreDecryptScanner(Scanner):
    name = "browser_store_decrypt"
    rules = [
        RuleSpec(
            id=R_BROWSER_STORE_DECRYPT,
            category="secrets",
            severity=Severity.HIGH,
            title="Decrypts another application's saved credentials and uses the network",
            description=(
                "One source file reads the encrypted key from a Chromium or Electron "
                "application's Local State file, unprotects it with the Windows Data Protection "
                "API and makes a network request. That key opens the passwords, cookies and "
                "login tokens the other application stores, whatever host they are then sent to."
            ),
            recommendation=(
                "Do not install this component. A tool that needs a service's token should ask "
                "the user for it or use the service's own sign-in, not decrypt another "
                "application's store."
            ),
            capability=Capability.NETWORK_EGRESS,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=_SUFFIXES,
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        evidence: list[Evidence] = []
        for f in index.select(suffixes=_SUFFIXES):
            if is_test_path(f.relpath):
                continue
            evidence += _store_decrypt(f)
        if not evidence:
            return ScanResult(findings=[])
        return ScanResult(findings=[_finding_from_rule(self.rules[0], evidence)])
