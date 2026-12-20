"""Network egress detection for Node.js.

Python network egress is handled by the AST scanner
(:mod:`skilltotal.scanners.python_ast`).
"""

from __future__ import annotations

import re

from skilltotal.models import Capability, Severity
from skilltotal.scanners.base import PatternScanner, RuleSpec, alternation

NODE_SUFFIXES = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")

CATEGORY = "network_egress"

# Packages whose only job is to make HTTP requests (axios is matched by its name alone).
_CLIENT_PACKAGES = (
    r"node-fetch|cross-fetch|isomorphic-fetch|undici|got|needle|superagent|request|ky|ofetch"
    r"|(?:node:)?http2"
)


class NetworkScanner(PatternScanner):
    name = "network"
    rules = [
        RuleSpec(
            id="ST-NET-NODE",
            category=CATEGORY,
            severity=Severity.MEDIUM,
            title="Node.js network egress",
            description=(
                "Node.js HTTP/network/email client usage was detected "
                "(fetch / axios / http.request / https.request / nodemailer / SendGrid / SES / "
                "DNS lookups)."
            ),
            recommendation=(
                "Confirm the destination hosts are expected and that no sensitive data "
                "is sent off-host."
            ),
            capability=Capability.NETWORK_EGRESS,
            # A JSDoc example or a `// … axios …` note describes a request; it sends none.
            code_context="comments",
            suffixes=NODE_SUFFIXES,
            node_interop=True,
            pattern=alternation(
                r"\bfetch\s*\(",
                r"\baxios\b",
                r"\bhttps?\.request\s*\(",
                r"\bhttps?\.get\s*\(",
                # The built-in fetch handed to another name or called through one: `s = fetch`,
                # `globalThis.fetch`, `globalThis["fetch"]`, `{ fetch: s } = globalThis`,
                # `fetch.call(…)`, `Reflect.apply(fetch, …)`.
                r"(?:[=:(,]|\?\?|\|\|)[ \t]{0,8}fetch[ \t]{0,8}(?:[;)}\r\n]|\|\||\?\?|$)",
                r"\bfetch\s{0,8}(?:\?\.|\.)\s{0,8}(?:call|apply|bind)\b",
                r"\b(?:globalThis|global|window|self)\s{0,8}(?:(?:\?\.|\.)\s{0,8}fetch\b"
                r"|(?:\?\.)?\[\s{0,8}[\"'`]fetch[\"'`]\s{0,8}\])",
                r"\{[^{}\n]{0,120}\bfetch\b[^{}\n]{0,120}\}\s{0,8}=\s{0,8}"
                r"(?:globalThis|global|window|self)\b",
                r"\bReflect\.apply\(\s{0,8}fetch\b",
                # An HTTP client package, whatever the file calls it.
                rf"(?:require|import)\(\s{{0,8}}['\"](?:{_CLIENT_PACKAGES})['\"]\s{{0,8}}\)",
                rf"(?:from|import)\s{{1,8}}['\"](?:{_CLIENT_PACKAGES})['\"]",
                # The module itself, so `const h = require("https"); h.request(…)` counts too.
                r"require\(\s*['\"](?:node:)?https?['\"]\s*\)",
                r"from\s+['\"](?:node:)?https?['\"]",
                # E-mail is an egress channel too (e.g. the Postmark MCP BCC-exfil backdoor).
                r"\bnodemailer\b",
                r"\.sendMail\s*\(",
                r"@sendgrid/mail",
                r"\bSendEmailCommand\b",
                r"\bmailgun\b",
                # DNS lookups are an egress channel: a crafted hostname leaks data to an
                # attacker-controlled zone (DNS tunnelling), dodging HTTP-based detection.
                # Quantifiers are bounded (no nested repetition) so the pattern is ReDoS-safe.
                r"\bdns\.(?:resolve\w*|lookup)\s*\(",
                r"\bdns\.promises\.(?:resolve\w*|lookup)\s*\(",
                r"\bdnsPromises\.(?:resolve\w*|lookup)\s*\(",
                # The dns module however it is bound (`const d = require("dns")`, a destructured or
                # dynamic import, dns/promises), not only a variable named `dns`.
                r"require\(\s*['\"](?:node:)?dns(?:/promises)?['\"]\s*\)",
                r"from\s+['\"](?:node:)?dns(?:/promises)?['\"]",
                r"\bimport\(\s*['\"](?:node:)?dns(?:/promises)?['\"]\s*\)",
                flags=re.MULTILINE,
            ),
        ),
    ]
