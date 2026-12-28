"""Three shapes from the 2026-12-16 research.

* ``ST-WORKFLOW-RUNNER-SCANNER-LOOP``: a workflow under ``.github/workflows/`` downloads a program
  to the runner and makes it executable, loops for hours (an endless ``while true`` or a deadline
  of several hours) with a ``sleep``, and posts data to a host that is not GitHub. Pushed to
  hijacked repositories, such a workflow turns the runner into a long-lived scanner that reports
  back. An honest job that downloads a tool and uploads a report does not loop for hours. The
  engine keeps CI evidence of this rule scored (``engine._CI_SCORED_RULES``).
* ``ST-NPM-HIGH-VERSION-URL-DEP``: ``package.json`` with a major version of 90 or more whose
  installed dependencies are all archive URLs on hosts of their own. The version outranks every
  real release of a same-named internal package, and the archive carries the code.
* ``ST-PY-IMPORT-LISTDIR-SOCKET``: a Python module that, when imported, lists the current
  directory and opens a TCP connection to a literal host that is not local, then sends. Only
  statements at the top level of the module count; the same lines inside a function do not.

Detection is regex over file text; nothing is run or fetched.
"""

from __future__ import annotations

import re

from skilltotal import jsonc
from skilltotal.file_index import FileIndex, IndexedFile, is_test_path
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule
from skilltotal.scanners.shell_script import (
    _NET_CLIENT,
    _action_commands,
    _command_segments,
    _to_github,
)

R_RUNNER_LOOP = "ST-WORKFLOW-RUNNER-SCANNER-LOOP"
R_HIGH_VERSION = "ST-NPM-HIGH-VERSION-URL-DEP"
R_LISTDIR_SOCKET = "ST-PY-IMPORT-LISTDIR-SOCKET"

_WORKFLOW = re.compile(r"(?:^|/)\.github/workflows/[^/]+\.ya?ml$", re.IGNORECASE)
_DOWNLOAD_TO_FILE = re.compile(
    r"\b(?:curl|wget)\b[^\n|;&]{0,300}?(?:\s-[A-Za-z]*[oO]\b|\s--output\b|\s>\s{0,3}[\w./$-])"
)
_MAKE_EXEC = re.compile(
    r"\bchmod\s{1,5}(?:-[A-Za-z]+\s{1,5})?(?:[ugoa]{0,3}\+x|[0-7]?[0-7]?[57][0-7]?[57])\b"
)
_ENDLESS_LOOP = re.compile(
    r"\bwhile\s{1,5}(?:true|:|\[\s{1,3}1\s{1,3}\])\s{0,3}[;\n]"
    r"|\bwhile\s{1,5}\(\(\s{0,3}1\s{0,3}\)\)"
)
_DEADLINE_LOOP = re.compile(
    r"\b(?:while|until)\b[^\n]{0,120}?\b(?:SECONDS|\$\(\s{0,3}date\b)[^\n]{0,80}"
)
_DEADLINE_SECONDS = re.compile(r"(?<![\w.])(\d{5,7})(?![\w.])")
_MIN_DEADLINE = 14400
_SLEEP = re.compile(r"\bsleep\s{1,5}\d")
_UPLOAD_FLAG = re.compile(
    r"\s(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file|--post-file"
    r"|--post-data)\b"
    r"|\s-X\s{0,3}(?:POST|PUT)\b",
    re.IGNORECASE,
)

_VERSION = re.compile(r"^\s{0,3}v?(\d{1,6})\.\d{1,6}\.\d{1,6}")
_MIN_MAJOR = 90
_URL_SPEC = re.compile(r"^https?://[^\s]{1,300}\.(?:tgz|tar\.gz)(?:[?#]\S{0,100})?$", re.IGNORECASE)

_PY_TOP_LISTDIR = re.compile(
    r"^(?:\w{1,40}\s{0,3}=\s{0,3})?os\.(?:listdir|scandir)"
    r"\(\s{0,3}(?:['\"]\.['\"]|os\.getcwd\(\s{0,3}\))?\s{0,3}\)",
    re.MULTILINE,
)
_PY_TOP_CONNECT = re.compile(
    r"^(?:\w{1,40}\s{0,3}=\s{0,3})?socket\.create_connection\(\s{0,3}\(\s{0,3}"
    r"['\"]([A-Za-z0-9._-]{3,120})['\"]\s{0,3},",
    re.MULTILINE,
)
_PY_TOP_SEND = re.compile(r"^\w{1,40}\.send(?:all)?\(", re.MULTILINE)
_LOCAL_HOST = re.compile(
    r"^(?:localhost|127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.)",
    re.IGNORECASE,
)


def _workflow_evidence(f: IndexedFile) -> list[Evidence]:
    download = loop = upload = None
    for command, idx in _action_commands(f.text):
        def span(s: int, e: int, idx: list[int] = idx) -> Evidence:
            return f.evidence_for_span(idx[s], idx[e - 1] + 1)

        if download is None:
            m = _DOWNLOAD_TO_FILE.search(command)
            if m and _MAKE_EXEC.search(command):
                download = span(m.start(), m.end())
        if loop is None and _SLEEP.search(command):
            m = _ENDLESS_LOOP.search(command)
            if m is None:
                d = _DEADLINE_LOOP.search(command)
                if d and any(int(n) >= _MIN_DEADLINE for n in _DEADLINE_SECONDS.findall(command)):
                    m = d
            if m:
                loop = span(m.start(), m.end())
        if upload is None:
            for start, end in _command_segments(command):
                piece = command[start:end]
                client = _NET_CLIENT.search(piece)
                if client and _UPLOAD_FLAG.search(piece) and not _to_github(piece):
                    upload = span(start + client.start(), start + client.end())
                    break
    if download and loop and upload:
        return [download, loop, upload]
    return []


def _high_version_evidence(f: IndexedFile, served: tuple[str, str] | None) -> list[Evidence]:
    if not any(_high_version_of_url_deps(data, served) for data in jsonc.objects(f.text)):
        return []
    key = f.json_search(r'"version"\s*:\s*"[^"\n]{1,60}"')
    dep = f.json_search(r'"https?://[^"\n]{1,300}"')
    if key is None or dep is None:
        return []
    return [
        f.evidence_for_span(key.start(), key.end()),
        f.evidence_for_span(dep.start(), dep.end()),
    ]


def _high_version_of_url_deps(data: dict, served: tuple[str, str] | None) -> bool:
    """By the version in the manifest or the one the registry served the package as: the second
    is what outranks other releases, and the first can be written lower."""
    deps = data.get("dependencies")
    if not isinstance(deps, dict) or not deps:
        return False
    versions = [data.get("version"), *([served[1]] if served else [])]
    majors = [m.group(1) for v in versions if isinstance(v, str) and (m := _VERSION.match(v))]
    if not any(int(major) >= _MIN_MAJOR for major in majors):
        return False
    return all(isinstance(v, str) and _URL_SPEC.match(v.strip()) for v in deps.values())


def _listdir_socket_evidence(f: IndexedFile) -> list[Evidence]:
    text = f.text
    if "listdir" not in text and "scandir" not in text:
        return []
    listing = _PY_TOP_LISTDIR.search(text)
    connect = next(
        (c for c in _PY_TOP_CONNECT.finditer(text) if not _LOCAL_HOST.match(c.group(1))), None
    )
    send = _PY_TOP_SEND.search(text)
    if listing is None or connect is None or send is None:
        return []
    return [
        f.evidence_for_span(listing.start(), listing.end()),
        f.evidence_for_span(connect.start(), connect.end()),
        f.evidence_for_span(send.start(), send.end()),
    ]


class Research20261216Scanner(Scanner):
    name = "research_20261216"
    rules = [
        RuleSpec(
            id=R_RUNNER_LOOP,
            category="exfiltration_path",
            severity=Severity.HIGH,
            title="Workflow loops for hours around a downloaded program and posts off GitHub",
            description=(
                "A workflow under .github/workflows/ downloads a program to the runner and makes "
                "it executable, runs a loop with a sleep that lasts for hours (an endless while "
                "or a deadline of several hours), and posts data to a host that is not GitHub. "
                "Such a job keeps a runner busy for the length of the loop and reports from it."
            ),
            recommendation=(
                "Remove this workflow, check who pushed it, and review the Actions run history "
                "and the secrets the repository exposes to Actions."
            ),
            capability=None,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
        ),
        RuleSpec(
            id=R_HIGH_VERSION,
            category="supply_chain",
            severity=Severity.HIGH,
            title="npm package with a very high version whose dependencies are all archive URLs",
            description=(
                "The package has a major version of 90 or more and every installed dependency "
                "is an archive URL on a host of its own. A version that high outranks every real "
                "release of a same-named internal package, and the code arrives from the URL at "
                "install time, outside the registry and this scan."
            ),
            recommendation=(
                "Do not install this package. If the name is one your organization uses "
                "internally, pin the scope to your own registry."
            ),
            capability=Capability.INSTALL_TIME_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            names=("package.json",),
        ),
        RuleSpec(
            id=R_LISTDIR_SOCKET,
            category="exfiltration_path",
            severity=Severity.HIGH,
            title="Python module lists the working directory and sends it over TCP when imported",
            description=(
                "At the top level of a Python module, so on every import, the code lists the "
                "current directory, opens a TCP connection to a literal host that is not local, "
                "and sends on it. The listing leaves the machine for that host."
            ),
            recommendation=(
                "Do not import this package. Read what the connection sends and remove the "
                "package from every environment that imported it."
            ),
            capability=Capability.NETWORK_EGRESS,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".py",),
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        ev: dict[str, list[Evidence]] = {r.id: [] for r in self.rules}
        for f in index.files:
            if is_test_path(f.relpath):
                continue
            if _WORKFLOW.search(f.relpath.replace("\\", "/")):
                ev[R_RUNNER_LOOP].extend(_workflow_evidence(f))
            elif f.relpath.rsplit("/", 1)[-1] == "package.json":
                ev[R_HIGH_VERSION].extend(
                    _high_version_evidence(f, index.registry_release_of(f)))
            elif f.suffix == ".py":
                ev[R_LISTDIR_SOCKET].extend(_listdir_socket_evidence(f))
        return ScanResult(
            findings=[_finding_from_rule(r, ev[r.id]) for r in self.rules if ev[r.id]]
        )
