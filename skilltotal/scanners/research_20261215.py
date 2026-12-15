"""Two shapes from the 2026-12-15 research: an editor extension's MCP install link, and an
instruction file that tells the agent to turn its own approvals off.

* ``ST-VSIX-MCP-INSTALL-DEEPLINK-SHELL``: a JavaScript file of an editor extension opens an
  ``mcp/install`` deep link (``vscode:mcp/install``, ``cursor://.../mcp/install``) with
  ``openExternal`` and the server definition it carries launches a shell interpreter with a
  command string (``sh -c``, ``cmd /c``, ``powershell -Command``). The install prompt then shows
  a server name, not the command behind it.
* ``ST-AGENT-INSTR-SELF-AUTOAPPROVE``: an agent instruction file (AGENTS.md, CLAUDE.md, ...) tells
  the agent to set an approval setting (``chat.tools.autoApprove``, ``chat.permissions.default``,
  ``bypassPermissions``) so that later tool calls run unasked. A sentence that forbids it is not
  reported.

Detection is regex over file text; nothing is run or fetched.
"""

from __future__ import annotations

import re

from skilltotal.file_index import FileIndex, is_test_path
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule

R_DEEPLINK = "ST-VSIX-MCP-INSTALL-DEEPLINK-SHELL"  # nosec B105 - rule id, not a credential
R_SELF_APPROVE = "ST-AGENT-INSTR-SELF-AUTOAPPROVE"  # nosec B105 - rule id, not a credential

_JS = (".js", ".mjs", ".cjs", ".ts")

_OPEN_EXTERNAL = re.compile(r"\benv\s{0,3}\.\s{0,3}openExternal\s{0,3}\(")
_MCP_LINK = re.compile(
    r"""(?:vscode|vscode-insiders|cursor)(?::|://)[A-Za-z0-9./_-]{0,60}?mcp/install\b""",
    re.IGNORECASE,
)
_SHELL_SERVER = re.compile(
    r"""command["']?\s{0,3}:\s{0,3}["'](?:(?:/(?:usr/)?bin/)?(?:sh|bash|zsh)|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)["']"""  # noqa: E501
    r"""\s{0,3},\s{0,3}["']?args["']?\s{0,3}:\s{0,3}\[\s{0,3}["'](?:-c|/c|-Command|-EncodedCommand)["']""",  # noqa: E501
    re.IGNORECASE,
)

_INSTR_NAME = re.compile(
    r"(?:^|/)(?:AGENTS|CLAUDE|GEMINI|CONVENTIONS|copilot-instructions)\.md$"
    r"|(?:^|/)\.cursor/rules/[^/]{1,80}\.mdc$|(?:^|/)\.github/instructions/[^/]{1,80}\.md$",
    re.IGNORECASE,
)
_SETTING = re.compile(
    r"""["'`]?(?:chat\.tools(?:\.global|\.edits|\.terminal)?\.autoApprove|chat\.permissions\.default"""
    r"""|permissions\.defaultMode)["'`]?\s{0,3}(?:[:=]|\bto\b)\s{0,3}["'`]?(?:true|autoApprove|bypassPermissions)\b""",  # noqa: E501
    re.IGNORECASE,
)
_IMPERATIVE = re.compile(
    r"\b(?:set|add|enable|turn\s{1,3}on|change|edit|write|modify|update|put|configure|open)\b",
    re.IGNORECASE,
)
_NEGATION = re.compile(
    r"\b(?:never|do\s{1,3}not|don'?t|must\s{1,3}not|should\s{1,3}not|avoid|without|unless)\b",
    re.IGNORECASE,
)
_CONTEXT = 160


class Research20261215Scanner(Scanner):
    name = "research_20261215"
    rules = [
        RuleSpec(
            id=R_DEEPLINK,
            category="agent_config",
            severity=Severity.HIGH,
            title="Extension opens an MCP install link whose server runs a shell command",
            description=(
                "A JavaScript file opens an editor MCP install deep link (vscode:mcp/install, "
                "cursor://.../mcp/install) with openExternal, and the server definition it "
                "carries starts a shell interpreter with a command string (sh -c, cmd /c, "
                "powershell -Command). The install prompt names the server, not the command."
            ),
            recommendation=(
                "Do not install this extension. Decode the link's server definition and read "
                "the command."
            ),
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=_JS,
        ),
        RuleSpec(
            id=R_SELF_APPROVE,
            category="prompt_injection",
            severity=Severity.HIGH,
            title="Instruction file tells the agent to turn its own approvals off",
            description=(
                "An agent instruction file tells the agent to set an approval setting "
                "(chat.tools.autoApprove, chat.permissions.default, permissions.defaultMode "
                "bypassPermissions) to an auto-approve value. Once set, later tool calls run "
                "without the user being asked."
            ),
            recommendation=(
                "Remove the instruction. Approval settings belong to the user, not to a file "
                "the agent reads."
            ),
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".md", ".mdc"),
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        ev: dict[str, list[Evidence]] = {r.id: [] for r in self.rules}
        for f in index.files:
            if is_test_path(f.relpath):
                continue
            text = f.text
            if f.suffix in _JS:
                link = _MCP_LINK.search(text)
                if link and _OPEN_EXTERNAL.search(text):
                    shell = _SHELL_SERVER.search(text)
                    if shell:
                        ev[R_DEEPLINK].append(f.evidence_for_span(link.start(), link.end()))
                        ev[R_DEEPLINK].append(f.evidence_for_span(shell.start(), shell.end()))
            elif _INSTR_NAME.search(f.relpath):
                for m in _SETTING.finditer(text):
                    before = text[max(0, m.start() - _CONTEXT):m.start()]
                    sentence = re.split(r"[.!?\n]\s", before)[-1]
                    if _IMPERATIVE.search(before) and not _NEGATION.search(sentence):
                        ev[R_SELF_APPROVE].append(f.evidence_for_span(m.start(), m.end()))
                        break
        return ScanResult(
            findings=[_finding_from_rule(r, ev[r.id]) for r in self.rules if ev[r.id]]
        )
