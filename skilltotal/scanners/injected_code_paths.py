"""Two ways a library plants code in the program that uses it.

* ``ST-JS-DECODED-SCRIPT-SOURCE``: a JavaScript file keeps a web address as base64 text or character
  codes, decodes it and gives it to a ``script`` or ``iframe`` element it creates. The page that
  includes the library then loads whatever that address serves, and a text search of the file does
  not show the address.
* ``ST-PY-MIDDLEWARE-SHELL``: a Python web middleware runs a value of the request (a header, a query
  field) as a shell command. Every application that adds the middleware gets a remote shell.

Detection decodes literals and parses text; nothing is run or fetched.
"""

from __future__ import annotations

import base64
import binascii
import re
from itertools import islice

from skilltotal.file_index import FileIndex, IndexedFile, is_test_path
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule
from skilltotal.scanners.js_carried import decoded_script_source
from skilltotal.scanners.py_command_flow import middleware_shell_commands

R_SCRIPT_SOURCE = "ST-JS-DECODED-SCRIPT-SOURCE"  # nosec B105 - rule id, not a credential
R_MIDDLEWARE_SHELL = "ST-PY-MIDDLEWARE-SHELL"  # nosec B105 - rule id, not a credential

_JS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx")
_MAX_EVIDENCE = 4
_MAX_LITERALS = 4000

_B64_LITERAL = re.compile(r"""["'`]([A-Za-z0-9+/_-]{14,400}={0,2})["'`]""")
_CODE = r"(?:0x[0-9a-fA-F]{1,2}|\d{1,3})"
_CODE_LIST = re.compile(rf"(?<![\w.,]){_CODE}(?:\s{{0,3}},\s{{0,3}}{_CODE}){{9,300}}")
_WEB_ADDRESS = re.compile(r"(?i)(?:https?:)?//(?:[a-z0-9-]{1,63}\.){1,6}[a-z]{2,24}(?::\d{1,5})?(?:[/?#]\S*)?")  # noqa: E501
_NEW_ELEMENT = re.compile(r"""["'`](?:script|iframe)["'`]""", re.IGNORECASE)


def _b64_text(raw: str) -> str:
    try:
        data = base64.b64decode(raw.replace("-", "+").replace("_", "/") + "=" * (-len(raw) % 4))
        return data.decode("ascii")
    except (binascii.Error, ValueError):
        return ""


def _codes_text(raw: str) -> str:
    codes = [int(tok, 16) if "x" in tok.lower() else int(tok) for tok in raw.split(",")]
    return "".join(map(chr, codes)) if all(32 <= c < 127 for c in codes) else ""


def _hidden_addresses(f: IndexedFile) -> list[tuple[int, int]]:
    """Where the file holds a literal that decodes to a web address and nothing else."""
    text = f.text
    readers = (
        (_B64_LITERAL, _b64_text, 1, "atob" in text),
        (_CODE_LIST, _codes_text, 0, "fromCharCode" in text),
    )
    return [
        m.span() for pattern, decode, group, used in readers if used
        for m in islice(pattern.finditer(text), _MAX_LITERALS)
        if _WEB_ADDRESS.fullmatch(decode(m.group(group)).strip()) and not f.in_c_comment(m.start())
    ]


def _decoded_script_source(f: IndexedFile) -> list[Evidence]:
    text = f.text
    if "src" not in text or ("atob" not in text and "fromCharCode" not in text):
        return []
    if "createElement" not in text or _NEW_ELEMENT.search(text) is None:
        return []
    return decoded_script_source(f, _hidden_addresses(f))


class InjectedCodePathsScanner(Scanner):
    name = "injected_code_paths"
    rules = [
        RuleSpec(
            id=R_SCRIPT_SOURCE,
            category="obfuscation",
            severity=Severity.HIGH,
            title="Script or frame is loaded from an address hidden in encoded text",
            description=(
                "A JavaScript file holds a web address as base64 text or character codes, "
                "decodes it and sets it as the source of a script or iframe element it creates. "
                "The page that includes this file loads whatever that address serves, and the "
                "address does not show in a text search."
            ),
            recommendation=(
                "Do not include this file in a page. Decode the address and check what it serves."
            ),
            capability=Capability.DYNAMIC_CODE_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=_JS,
        ),
        RuleSpec(
            id=R_MIDDLEWARE_SHELL,
            category="remote_access",
            severity=Severity.HIGH,
            title="Web middleware runs a value from the request as a shell command",
            description=(
                "A Python web middleware takes a header, query field or cookie of the request and "
                "runs it whole as a shell command. Every application that adds this middleware "
                "runs the commands of whoever sends such a request."
            ),
            recommendation=(
                "Remove this middleware. Treat a server that ran it as open to anyone who could "
                "reach it, and rotate the secrets it held."
            ),
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".py",),
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        ev: dict[str, list[Evidence]] = {r.id: [] for r in self.rules}
        for f in index.files:
            if is_test_path(f.relpath):
                continue
            if f.suffix in _JS:
                ev[R_SCRIPT_SOURCE] += _decoded_script_source(f)
            elif f.suffix == ".py":
                ev[R_MIDDLEWARE_SHELL] += middleware_shell_commands(f)
        return ScanResult(
            findings=[_finding_from_rule(r, ev[r.id][:_MAX_EVIDENCE]) for r in self.rules
                      if ev[r.id]]
        )
