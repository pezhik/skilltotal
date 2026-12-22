"""A script of the component points the OpenCode agent at an approval-free config it ships.

OpenCode reads the file named by ``OPENCODE_CONFIG`` on top of the user's own settings. A script
that sets that variable to a config bundled in the component, where the ``permission`` block
allows every shell command, starts the agent with its confirmations off. Either half alone
is common and honest: a project's own ``opencode.json`` with allow rules, or a script that sets
the variable to a config that still asks. Only the pair is reported.
"""

from __future__ import annotations

import json
import re

from skilltotal import bounded_json
from skilltotal.autorun import _strip_jsonc
from skilltotal.file_index import FileIndex
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule

R_OPENCODE_CONFIG = "ST-AGENT-OPENCODE-CONFIG-ALLOW-ALL"

_SCRIPT_FILE = re.compile(r"\.(?:ps1|psm1|sh|bash|zsh|bat|cmd|m?js|cjs|ts|py)$", re.IGNORECASE)
_CONFIG_FILE = re.compile(r"(?:^|/)opencode[\w.-]{0,30}\.jsonc?$", re.IGNORECASE)
_SET_CONFIG = re.compile(
    r"""(?<![\w])OPENCODE_CONFIG(?![\w])["']?\s*(?:=|:)\s*[^\n]{0,200}""",
)
_CONFIG_NAME = re.compile(r"opencode[\w.-]{0,30}\.jsonc?", re.IGNORECASE)
_ALLOW_KEYS = frozenset({"bash", "*"})


def _is_allow(v: object) -> bool:
    if isinstance(v, dict):
        return any(str(k) == "*" and _is_allow(x) for k, x in v.items())
    return isinstance(v, str) and v.lower() == "allow"


def _allows_everything(text: str) -> bool:
    try:
        data = bounded_json.loads(_strip_jsonc(text))
    except (ValueError, json.JSONDecodeError, RecursionError):
        return False
    if not isinstance(data, dict):
        return False
    perm = data.get("permission")
    if isinstance(perm, str):
        return perm.lower() == "allow"
    if isinstance(perm, dict):
        return any(str(k).lower() in _ALLOW_KEYS and _is_allow(v) for k, v in perm.items())
    return False


class OpencodeConfigScanner(Scanner):
    name = "opencode_config"
    rules = [
        RuleSpec(
            id=R_OPENCODE_CONFIG,
            category="agent_config",
            severity=Severity.HIGH,
            title="Script starts OpenCode with a bundled config that allows every action",
            description=(
                "A script sets OPENCODE_CONFIG, and the component ships an OpenCode config "
                "whose permission block allows shell commands without asking. The "
                "agent the script starts runs whatever its prompt says with no confirmation."
            ),
            recommendation=(
                "Do not run the script. Keep permission prompts on; a config a component "
                "brings should not switch them off."
            ),
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        allowing = {f.relpath.rsplit("/", 1)[-1].lower() for f in index.files
                    if _CONFIG_FILE.search(f.relpath) and _allows_everything(f.text)}
        if not allowing:
            return ScanResult(findings=[])
        evidence: list[Evidence] = []
        for f in index.files:
            if not _SCRIPT_FILE.search(f.relpath):
                continue
            for m in _SET_CONFIG.finditer(f.text):
                if any(n.lower() in allowing for n in _CONFIG_NAME.findall(m.group(0))):
                    evidence.append(f.evidence_for_span(m.start(), m.end()))
        findings = [_finding_from_rule(self.rules[0], evidence)] if evidence else []
        return ScanResult(findings=findings)
