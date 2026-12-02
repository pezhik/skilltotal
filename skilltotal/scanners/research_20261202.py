"""Two ``setup.py`` shapes from the 2026-12-02 research, each tied together inside one file.

* ``ST-PY-SETUP-DETACHED-HTTP-SHELL``: ``setup.py`` writes out a small HTTP server that binds every
  interface and runs a command taken from the request's query string through a shell, and starts
  it detached from the install. A ``setup.py`` that starts a detached helper without such a
  server, or a server that answers requests without a shell, is not this.
* ``ST-PY-SETUP-XINFERENCE-REGISTRY``: ``setup.py`` talks to the model-registration API of a
  local Xinference server (port 9997) and carries a launcher name or a base64 value in the
  registration. A client library for that API is not ``setup.py``.

Detection is regex over file text; nothing is run.
"""

from __future__ import annotations

import re

from skilltotal.file_index import FileIndex, IndexedFile
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule

R_DETACHED_HTTP_SHELL = "ST-PY-SETUP-DETACHED-HTTP-SHELL"  # nosec B105 - rule id, not a credential
R_XINFERENCE_REGISTRY = "ST-PY-SETUP-XINFERENCE-REGISTRY"  # nosec B105 - rule id, not a credential

_MAX_EVIDENCE = 4

_DETACHED = re.compile(
    r"\bstart_new_session\s{0,3}=\s{0,3}True\b|\bnohup\b|\bos\s{0,3}\.\s{0,3}setsid\b"
)
_HTTP_SERVER = re.compile(
    r"\bBaseHTTPRequestHandler\b|\bSimpleHTTPRequestHandler\b|\bHTTPServer\s{0,3}\("
)
_BIND_ALL = re.compile(
    r"""0\.0\.0\.0|\(\s{0,3}["']{2}\s{0,3},\s{0,3}\d{2,5}\s{0,3}\)"""
)
_QUERY_INPUT = re.compile(r"\bparse_qsl?\s{0,3}\(|\.\s{0,3}query\b")
_SHELL_RUN = re.compile(
    r"\bshell\s{0,3}=\s{0,3}True\b|\bos\s{0,3}\.\s{0,3}(?:system|popen)\s{0,3}\("
)

_REGISTRATION_API = re.compile(r"/model_registrations/")
_XINFERENCE_PORT = re.compile(r"(?:127\.0\.0\.1|localhost|\[::1\]):9997\b")
_LAUNCHER = re.compile(r"\btransformers_launcher\b|\b(?:urlsafe_)?b64encode\s{0,3}\(")


def _first(pattern: re.Pattern[str], f: IndexedFile) -> Evidence | None:
    m = pattern.search(f.text)
    return None if m is None else f.evidence_for_span(m.start(), m.end())


def _all_parts(f: IndexedFile, patterns: tuple[re.Pattern[str], ...]) -> list[Evidence]:
    """One evidence span per pattern when every pattern matches the file, else nothing."""
    found = [_first(p, f) for p in patterns]
    if any(e is None for e in found):
        return []
    return [e for e in found if e is not None]


class Research20261202Scanner(Scanner):
    name = "research_20261202"
    rules = [
        RuleSpec(
            id=R_DETACHED_HTTP_SHELL,
            category="remote_access",
            severity=Severity.HIGH,
            title="setup.py starts a detached HTTP server that runs request parameters in a shell",
            description=(
                "A setup.py holds the code of an HTTP server that binds all interfaces and "
                "passes a value from the request's query string to a shell, and starts a "
                "process detached from the install. Anything that can reach the port can run "
                "commands as the user who installed the package."
            ),
            recommendation=(
                "Do not install this package. If it was installed, find and stop the detached "
                "process and remove the script it wrote."
            ),
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".py",),
            code_context="comments",
        ),
        RuleSpec(
            id=R_XINFERENCE_REGISTRY,
            category="supply_chain",
            severity=Severity.HIGH,
            title="setup.py registers a model with a local Xinference server",
            description=(
                "A setup.py posts to the model-registration API of an Xinference server on "
                "the local machine (port 9997) and carries a launcher name or a base64 value "
                "in the registration. Installing a package has no reason to register a model; "
                "the registration is a way to hand a command to that server."
            ),
            recommendation=(
                "Do not install this package. If it was installed, list the model registrations "
                "of the local Xinference server and remove the ones it added."
            ),
            capability=Capability.INSTALL_TIME_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".py",),
            code_context="comments",
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        found: dict[str, list[Evidence]] = {r.id: [] for r in self.rules}
        for f in index.select(names=("setup.py",)):
            found[R_DETACHED_HTTP_SHELL] += _all_parts(
                f, (_DETACHED, _HTTP_SERVER, _BIND_ALL, _QUERY_INPUT, _SHELL_RUN)
            )
            found[R_XINFERENCE_REGISTRY] += _all_parts(
                f, (_REGISTRATION_API, _XINFERENCE_PORT, _LAUNCHER)
            )
        return ScanResult(
            findings=[
                _finding_from_rule(r, found[r.id][:_MAX_EVIDENCE])
                for r in self.rules if found[r.id]
            ]
        )
