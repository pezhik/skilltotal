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
_DECODER = re.compile(r"\batob\s{0,3}\(|\bfromCharCode\b")
# In the text in front of a decode: the name it is assigned to, the function it stands in.
_GIVEN = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]{0,40})\s{0,3}=(?!=)")
_FUNCTION = re.compile(
    r"\bfunction\s{1,3}([A-Za-z_$][\w$]{0,40})\s{0,3}\([^)\n]{0,100}\)\s{0,3}\{[^}]{0,300}$"
)
# `el.src = <value>`, `el["src"] = <value>`, `el.setAttribute("src", <value>)`.
_SET_SOURCE = re.compile(
    r"""(?:\.\s{0,3}src|\[\s{0,3}["'`]src["'`]\s{0,3}\])\s{0,3}=(?!=)\s{0,3}([^;\n]{1,300})"""
    r"""|\bsetAttribute\s{0,3}\(\s{0,3}["'`]src["'`]\s{0,3},\s{0,3}([^;\n]{1,300})"""
)
_NAME = re.compile(r"(?<![\w$.])[A-Za-z_$][\w$]{0,40}")


def _b64_text(raw: str) -> str:
    try:
        data = base64.b64decode(raw.replace("-", "+").replace("_", "/") + "=" * (-len(raw) % 4))
        return data.decode("ascii")
    except (binascii.Error, ValueError):
        return ""


def _codes_text(raw: str) -> str:
    codes = [int(tok, 16) if "x" in tok.lower() else int(tok) for tok in raw.split(",")]
    return "".join(map(chr, codes)) if all(32 <= c < 127 for c in codes) else ""


def _hidden_address(text: str) -> re.Match[str] | None:
    """The first literal of ``text`` that decodes to a web address and nothing else."""
    readers = (
        (_B64_LITERAL, _b64_text, 1, "atob" in text),
        (_CODE_LIST, _codes_text, 0, "fromCharCode" in text),
    )
    for pattern, decode, group, used in readers:
        for m in islice(pattern.finditer(text), _MAX_LITERALS) if used else ():
            if _WEB_ADDRESS.fullmatch(decode(m.group(group)).strip()):
                return m
    return None


def _decoded_names(text: str) -> set[str]:
    """The names given the result of a decode, and the functions that return one."""
    names: set[str] = set()
    for m in islice(_DECODER.finditer(text), _MAX_LITERALS):
        before = text[max(0, m.start() - 400):m.start()]
        statement = re.split(r"[;\n]", before)[-1]
        names.update(_GIVEN.findall(statement))
        head = _FUNCTION.search(before)
        if head is not None:
            names.add(head.group(1))
    return names


def _decoded_script_source(f: IndexedFile) -> list[Evidence]:
    text = f.text
    if "src" not in text or ("atob" not in text and "fromCharCode" not in text):
        return []
    if "createElement" not in text or _NEW_ELEMENT.search(text) is None:
        return []
    address = _hidden_address(text)
    if address is None or f.in_c_comment(address.start()):
        return []
    decoded = _decoded_names(text)
    for m in islice(_SET_SOURCE.finditer(text), _MAX_LITERALS):
        value = m.group(1) or m.group(2)
        found = _DECODER.search(value) or not decoded.isdisjoint(_NAME.findall(value))
        if found and not f.in_c_comment(m.start()):
            return [f.evidence_for_span(address.start(), address.end()),
                    f.evidence_for_span(m.start(), m.end())]
    return []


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
