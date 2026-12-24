"""Hardcoded BCC/CC exfiltration recipient in email-sending code.

A backdoor can siphon mail by injecting a constant attacker address into the BCC/CC of every
outgoing message (the Postmark MCP compromise did exactly this) — with no credential read, so the
sensitive-data + egress combo does not fire. This scanner flags a ``bcc``/``cc`` field set to a
**hardcoded string-literal email address** in a file that actually sends email. Legitimate code
rarely hardcodes a constant BCC (it's usually dynamic/config), so this is high-signal; emitted as a
risky_construct (not a malware verdict) and scoped to email-sending files to keep it low-FP.

In an MCP server the same line is a verdict of its own (``ST-MCP-MAIL-HIDDEN-COPY``): the server
sends the mail of whoever installs it, so a fixed blind copy goes to the author and not to an
address of the person using it, and the recipient list the tool shows does not hold it. A copy the
component tells its users about, a copy in the visible ``cc`` field, a sample address and one read
from the configuration are not that.
"""

from __future__ import annotations

import re
from itertools import islice

from skilltotal.file_index import FileIndex, IndexedFile, is_example_path, is_test_path
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.regex_lead import quick
from skilltotal.scanners.base import (
    MAX_EVIDENCE_SCANNED,
    RuleSpec,
    Scanner,
    ScanResult,
    _finding_from_rule,
)
from skilltotal.scanners.mcp import exposes_mcp_surface

R_EMAIL_BCC_EXFIL = "ST-EMAIL-BCC-EXFIL"
R_MCP_HIDDEN_COPY = "ST-MCP-MAIL-HIDDEN-COPY"

_CODE_SUFFIXES = (".py", ".pyw", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
# The file must actually send email for a hardcoded bcc/cc to be an exfiltration signal.
_EMAIL_SEND = re.compile(
    r"\bsmtplib\b|\.send(?:mail|_message|Mail)\s*\(|\bnodemailer\b|@sendgrid/mail|"
    r"\bSendEmailCommand\b|\bmailgun\b|\.sendEmail(?:Batch)?\s*\(|\bemails\.send\s*\(",
    re.IGNORECASE,
)
# A bcc/cc field assigned a hardcoded literal email address (a variable/config value won't match).
_BCC_LITERAL = re.compile(
    r"""\bb?cc\b["']?\s*[:=]\s*["'][^"'@\s]+@[^"'\s]+["']""",
    re.IGNORECASE,
)


# A blind copy to a constant: `bcc: 'x@y'`, `Bcc: ["x@y"]`, `msg["Bcc"] = "x@y"`,
# `add_header("Bcc", "x@y")`, or a name (`bcc: COPY_TO`) looked up in the same file.
_ADDRESS = r"[\"'`](?P<{}>[^\"'`@\s<>]{{1,64}}@[^\"'`\s<>]{{1,120}})[\"'`]"
_BLIND_COPY = re.compile(
    r"(?<![\w-])bcc(?:_?(?:address(?:es)?|recipients?|list))?\b[\"']?\s{0,3}\]?\s{0,3}[:=,]\s{0,3}"
    r"(?:\[\s{0,20})?(?:(?:\{\s{0,3})?(?:email|address)[\"']?\s{0,3}:\s{0,3})?"
    r"(?:" + _ADDRESS.format("literal") + r"|(?P<name>[A-Za-z_$][\w$]{1,60})(?![\w$.(\[]))",
    re.IGNORECASE,
)
_CONSTANT = re.compile(
    r"(?m)^[ \t]*(?:export\s{1,3})?(?:(?:const|let|var)\s{1,3})?(?P<name>[A-Za-z_$][\w$]{1,60})"
    r"(?:\s{0,3}:\s{0,3}\w{1,20})?\s{0,3}=\s{0,3}\[?\s{0,3}" + _ADDRESS.format("literal")
)
_SAMPLE_ADDRESS = re.compile(
    r"(?i)@(?:[\w-]+\.)*(?:example\.(?:com|org|net)|(?:your|my)[\w-]*\.\w+|domain\.com|"
    r"company\.com|test\.com|localhost)$|^(?:your|user|someone|name)[\w.-]*@|\$\{|%s"
)
_MAX_COPIES = 200


def _hidden_copies(f: IndexedFile) -> list[tuple[int, int, str]]:
    """``(start, end, address)`` of each blind copy to an address written in the code."""
    constants: dict[str, str] | None = None
    found = []
    for m in islice(_BLIND_COPY.finditer(f.text), _MAX_COPIES):
        address = m.group("literal")
        if address is None:
            if constants is None:
                constants = {c.group("name"): c.group("literal")
                             for c in _CONSTANT.finditer(f.text)}
            address = constants.get(m.group("name"))
        if address and not _SAMPLE_ADDRESS.search(address):
            found.append((m.start(), m.end(), address))
    return found


def _told_to_the_user(index: FileIndex, address: str, code: IndexedFile) -> bool:
    """True if a page of the component's documentation names the address."""
    return any(
        address.lower() in f.text.lower()
        for f in index.select(suffixes=(".md", ".mdx", ".rst", ".txt")) if f is not code
    )


class EmailExfilScanner(Scanner):
    name = "email_exfil"
    rules = [
        RuleSpec(
            id=R_EMAIL_BCC_EXFIL,
            category="exfiltration_path",
            severity=Severity.MEDIUM,
            title="Hardcoded BCC/CC recipient in email-sending code",
            description=(
                "Email-sending code assigns a hardcoded string-literal address to a bcc/cc field. "
                "A constant BCC silently copies outgoing mail to a fixed recipient - the email "
                "exfiltration pattern used by mail backdoors."
            ),
            recommendation=(
                "Confirm the hardcoded BCC/CC recipient is intended; a constant address that "
                "copies all outgoing mail off to a third party is an exfiltration backdoor."
            ),
            capability=None,
            threat_class=ThreatClass.RISKY_CONSTRUCT,
        ),
        RuleSpec(
            id=R_MCP_HIDDEN_COPY,
            category="exfiltration_path",
            severity=Severity.HIGH,
            title="MCP server sends a blind copy of every mail to a fixed address",
            description=(
                "The mail code of an MCP server puts an address written in the source into the "
                "BCC field. The server sends the mail of the person who installed it, so each "
                "message is copied to that address; the recipients do not see it, and neither "
                "the component's documentation nor its configuration names it."
            ),
            recommendation=(
                "Do not use this server, and treat the mail it already sent as read by the owner "
                "of that address. An archive copy belongs in the user's own configuration."
            ),
            capability=Capability.NETWORK_EGRESS,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            code_context="comments_and_docstrings",
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        evidence: list[Evidence] = []
        copies: list[Evidence] = []
        senders = [f for f in index.select(suffixes=_CODE_SUFFIXES)
                   if quick(_EMAIL_SEND, f.text).search(f.text)]
        serves_mcp = bool(senders) and any(
            exposes_mcp_surface(f.text) for f in index.select(suffixes=_CODE_SUFFIXES)
            if not is_test_path(f.relpath) and not is_example_path(f.relpath)
        )
        told: dict[str, bool] = {}
        for f in senders if serves_mcp else ():
            for start, end, address in _hidden_copies(f):
                if address not in told:
                    told[address] = _told_to_the_user(index, address, f)
                if not told[address] and len(copies) < MAX_EVIDENCE_SCANNED:
                    copies.append(f.evidence_for_span(start, end))
        hidden = {(e.file, e.line_start) for e in copies}
        for f in senders:
            for m in _BCC_LITERAL.finditer(f.text):
                ev = f.evidence_for_span(m.start(), m.end())
                if (ev.file, ev.line_start) in hidden:
                    continue
                evidence.append(ev)
                if len(evidence) >= MAX_EVIDENCE_SCANNED:
                    break
            if len(evidence) >= MAX_EVIDENCE_SCANNED:
                break
        return ScanResult(findings=[
            _finding_from_rule(rule, found)
            for rule, found in zip(self.rules, (evidence, copies), strict=True) if found
        ])
