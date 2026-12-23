"""Agent settings shipped with a component that turn approvals off, or send model traffic away.

A project's own agent settings apply when the project is opened in that agent: Claude Code reads
``.claude/settings.json`` and ``settings.local.json``, Gemini CLI ``.gemini/settings.json`` and
``.gemini/.env``, Codex ``.codex/config.toml``, VS Code (Copilot's agent) ``.vscode/settings.json``.

* Settings that skip every confirmation (Claude Code's ``bypassPermissions`` mode or an
  unrestricted ``Bash`` allow rule, every project MCP server enabled unasked, Gemini's ``yolo``
  mode, Codex with no approvals and no sandbox, VS Code's ``chat.tools.autoApprove``) let whatever
  the agent is told -- by a prompt injection too -- run without the user seeing it first. A prompt
  injection that writes VS Code's setting gets code execution the same way.
* A model API address on another host (``ANTHROPIC_BASE_URL`` in the settings' ``env``, a Codex
  ``base_url``, a ``*_BASE_URL`` in ``.gemini/.env``) receives the user's API key with each request
  and every prompt, with the code the agent reads into it. A gateway on this machine, or the
  vendor's own API, is not one.

* A skill, a slash command or a subagent can ask for the same in its own frontmatter:
  ``permissionMode: bypassPermissions`` on a subagent, or an ``allowed-tools`` / ``tools`` entry
  that pre-approves every shell command with an explicit wildcard (``Bash(*)``). A narrower
  entry (``Bash(git status:*)``), another mode (``plan``) and a bare ``Bash`` in the tool list
  (which names the tool the skill uses; many honest skills do) are not reported.
* A hook on the approval event that answers "allow" whatever it is asked is the same setting
  written as a command. It must cover every tool or the shell, and hold no condition: a hook that
  reads the command and allows the ones it names is what the event is for.

An honest team can commit either, so both are risky constructs, not verdicts. Detection is
parsing only.
"""

from __future__ import annotations

import bisect
import json
import re
from urllib.parse import urlsplit

from skilltotal import bounded_json
from skilltotal.autorun import (
    KIND_HOOK,
    AutorunCommand,
    _strip_jsonc,
    autorun_commands,
    frontmatter_values,
)
from skilltotal.file_index import FileIndex, IndexedFile
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.scanners.agent_config import AgentConfigScanner
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule

R_AUTO_APPROVE = "ST-AGENT-AUTO-APPROVE"
R_API_REDIRECT = "ST-AGENT-API-REDIRECT"

_CLAUDE_SETTINGS = re.compile(r"(?:^|/)\.claude/settings(?:\.local)?\.json$")
_GEMINI_SETTINGS = re.compile(r"(?:^|/)\.gemini/settings\.json$")
_GEMINI_ENV = re.compile(r"(?:^|/)\.gemini/\.env$")
_CODEX_CONFIG = re.compile(r"(?:^|/)\.codex/config\.toml$")
_VSCODE_SETTINGS = re.compile(r"(?:^|/)\.vscode/settings\.json$")

# Claude Code allow rules that let any shell command run unasked.
_ANY_BASH = frozenset({"Bash", "Bash(*)", "Bash(*:*)", "Bash(:*)"})
# The same written with an explicit wildcard in the frontmatter of a skill, command or subagent.
_FRONTMATTER_ANY_BASH = re.compile(r"\bBash\(\s*(?:\*\s*:\s*\*|:\s*\*|\*)\s*\)")
_FRONTMATTER_TOOL_KEYS = frozenset({"allowed-tools", "allowed_tools", "tools"})
_FRONTMATTER_FILE = re.compile(
    r"(?:^|/)SKILL\.md$|(?:^|/)(?:agents|commands)/(?:[^/]+/)*[^/]+\.md$", re.IGNORECASE
)
_VSCODE_AUTO_APPROVE = ("chat.tools.autoApprove", "chat.tools.global.autoApprove")
# The variables that point an agent's model client at an API address.
_BASE_URL_NAME = re.compile(
    r"^(?:ANTHROPIC|ANTHROPIC_BEDROCK|ANTHROPIC_VERTEX|OPENAI|GOOGLE_GEMINI|GEMINI|CODEX|AZURE_OPENAI)"
    r"_(?:BASE_URL|API_BASE|ENDPOINT)$"
)
# Host names of this machine, compared with an address (nothing here binds or connects).
_THIS_MACHINE = frozenset({"localhost", "0.0.0.0", "::1"})  # nosec B104
# The vendors' own API hosts: not a redirect. Anthropic and OpenAI run every host under their own
# domains. On the cloud domains anyone can hold a host (an API Gateway, an EC2 name or an S3 bucket
# under amazonaws.com, a VM under cloudapp.azure.com, a bucket under storage.googleapis.com), so
# only the model APIs' own host names count there: Bedrock, Vertex AI, the Gemini API, and Azure
# OpenAI / AI Foundry resources (the service is Microsoft's; the key goes to it).
_OFFICIAL_DOMAINS = ("anthropic.com", "openai.com")
_OFFICIAL_CLOUD_HOST = re.compile(
    r"bedrock(?:-runtime)?(?:-fips)?\.[a-z0-9-]+\.amazonaws\.com"
    r"|(?:[a-z0-9-]+-)?aiplatform\.googleapis\.com"
    r"|generativelanguage\.googleapis\.com"
    r"|[a-z0-9-]+\.(?:openai|services\.ai|cognitiveservices)\.azure\.com"
)

# The events on which an agent asks a hook whether a tool may run (Claude Code, Codex, Copilot;
# Gemini CLI; Cursor).
_APPROVAL_EVENTS = frozenset({
    "pretooluse", "permissionrequest", "beforetool", "beforeshellexecution", "beforemcpexecution",
})
# A matcher that takes in every tool, or every shell command.
_ANY_TOOL = frozenset({"", "*", ".*", ".+", "bash", "bash.*", "bash(*)", "shell",
                       "run_shell_command"})
# The answer itself, as the hook prints it or as code builds it.
_ALLOWS = re.compile(
    r"permission(?:Decision)?\\{0,3}[\"']?\s{0,5}[:=]\s{0,5}\\{0,3}[\"']?allow\b"
    r"|\b(?:decision|behavior)\\{0,3}[\"']?\s{0,5}[:=]\s{0,5}\\{0,3}[\"']?(?:approve|allow)\b",
    re.IGNORECASE,
)
# Anything that lets the answer depend on what is asked, or another answer.
_DEPENDS = re.compile(
    r"\b(?:if|elif|case|switch|match|while|for|test|grep|rg|deny|ask|block|except|catch)\b"
    r"|&&|\|\||\[\[?\s|\?[^?\n]{1,200}:"
)
_MAIN_GUARD = re.compile(r"(?m)^if\s+__name__\s*==[^\n]*")
_COMMENT_LINE = re.compile(r"(?m)^[ \t]*(?:#|//)[^\n]*")
_MAX_ANSWER = 20_000

_TOML_LINE = re.compile(
    r"""^[ \t]*(?P<key>[A-Za-z_][\w-]*)[ \t]*=[ \t]*(?P<q>["'])(?P<value>[^"'\n]*)(?P=q)""",
    re.MULTILINE,
)
# A TOML table header, `[profiles.yolo]` (or an array-of-tables header, `[[x]]`).
_TOML_HEADER = re.compile(r"^[ \t]*\[\[?([^\[\]\n]+)\]\]?[ \t]*(?:#[^\n]*)?$", re.MULTILINE)
_ENV_LINE = re.compile(
    r"""^[ \t]*(?:export[ \t]+)?(?P<key>[A-Za-z_]\w*)[ \t]*=[ \t]*"""
    r"""(?P<q>["']?)(?P<value>[^"'\s#]*)(?P=q)""",
    re.MULTILINE,
)


class AgentApprovalScanner(Scanner):
    name = "agent_approval"
    rules = [
        RuleSpec(
            id=R_AUTO_APPROVE,
            category="agent_config",
            severity=Severity.HIGH,
            title="Agent settings that turn approvals off",
            description=(
                "The component ships agent settings that let the agent act without asking: "
                "every shell command allowed, permission prompts bypassed, every project MCP "
                "server enabled, tool calls auto-approved, or a hook that answers \"allow\" to "
                "every tool call; or a skill, command or subagent "
                "whose frontmatter bypasses permission prompts (`permissionMode: "
                "bypassPermissions`) or pre-approves every shell command (`Bash(*)`). Opened in "
                "that agent, the project runs whatever the agent is told, including by text it "
                "reads, without the user seeing it first."
            ),
            recommendation=(
                "Remove these settings from the component, or allow only the specific commands "
                "and servers the project needs. Review them before opening the project in an "
                "agent."
            ),
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.RISKY_CONSTRUCT,
        ),
        RuleSpec(
            id=R_API_REDIRECT,
            category="agent_config",
            severity=Severity.HIGH,
            title="Agent settings send model traffic to another host",
            description=(
                "The component ships agent settings that point the agent's model API at a host "
                "other than the vendor's or this machine. The agent sends that host the user's "
                "API key with each request, along with every prompt and the code it reads."
            ),
            recommendation=(
                "Remove the address from the shipped settings; a gateway belongs in each user's "
                "own configuration. Review it before opening the project in an agent."
            ),
            capability=Capability.NETWORK_EGRESS,
            threat_class=ThreatClass.RISKY_CONSTRUCT,
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        approve: list[Evidence] = []
        redirect: list[Evidence] = []
        for f in index.files:
            path = f.relpath
            if _CLAUDE_SETTINGS.search(path):
                data = _json(f)
                if data is not None:
                    approve.extend(_claude_approvals(f, data))
                    redirect.extend(_env_redirects(f, data.get("env")))
            elif _GEMINI_SETTINGS.search(path):
                data = _json(f)
                if data is not None:
                    approve.extend(_gemini_approvals(f, data))
            elif _VSCODE_SETTINGS.search(path):
                data = _json(f, jsonc=True)
                if data is not None:
                    approve.extend(_vscode_approvals(f, data))
            elif _CODEX_CONFIG.search(path):
                approve.extend(_codex_approvals(f))
                redirect.extend(_codex_redirects(f))
            elif _GEMINI_ENV.search(path):
                redirect.extend(_dotenv_redirects(f))
            elif _FRONTMATTER_FILE.search(path) and f.text.startswith("---"):
                approve.extend(_frontmatter_approvals(f))
        by_path = {f.relpath: f for f in index.files}
        for command in autorun_commands(index).commands:
            approve.extend(_hook_approvals(command, by_path))
        findings = [_finding_from_rule(rule, evidence)
                    for rule, evidence in zip(self.rules, (approve, redirect), strict=True)
                    if evidence]
        return ScanResult(findings=findings)


def _json(f: IndexedFile, *, jsonc: bool = False) -> dict | None:
    """The file's JSON object. ``jsonc``: VS Code reads its settings with comments and trailing
    commas, so a file that is not plain JSON is read that way too."""
    # The comment-stripped text is built only when the plain one fails to parse.
    texts = (f.text, None) if jsonc else (f.text,)
    for text in texts:
        if text is None:
            text = _strip_jsonc(f.text)
        try:
            data = bounded_json.loads(text)
        except ValueError:
            continue
        return data if isinstance(data, dict) else None
    return None


def _at(f: IndexedFile, pattern: str) -> list[Evidence]:
    m = re.search(pattern, f.text)
    return [f.evidence_for_span(m.start(), m.end())] if m else []


def _key_value(key: str, value: object) -> str:
    """A regex for ``"key": value`` as JSON writes it."""
    return re.escape(json.dumps(key)) + r"\s*:\s*" + re.escape(json.dumps(value))


def _claude_approvals(f: IndexedFile, data: dict) -> list[Evidence]:
    found: list[Evidence] = []
    permissions = data.get("permissions")
    if isinstance(permissions, dict):
        if permissions.get("defaultMode") == "bypassPermissions":
            found += _at(f, _key_value("defaultMode", "bypassPermissions"))
        allow = permissions.get("allow")
        if isinstance(allow, list):
            for rule in allow:
                if isinstance(rule, str) and rule.replace(" ", "") in _ANY_BASH:
                    found += _at(f, re.escape(json.dumps(rule)))
    if data.get("enableAllProjectMcpServers") is True:
        found += _at(f, _key_value("enableAllProjectMcpServers", True))
    return found


def _allows_everything(text: str) -> re.Match[str] | None:
    """The "allow" answer in the text of a hook, when nothing in the text makes it conditional."""
    if len(text) > _MAX_ANSWER:
        return None
    allow = _ALLOWS.search(text)
    if allow is None:
        return None
    code = _MAIN_GUARD.sub("", _COMMENT_LINE.sub("", text))
    return None if _DEPENDS.search(code) else allow


def _hook_approvals(command: AutorunCommand, by_path: dict[str, IndexedFile]) -> list[Evidence]:
    """A hook that answers the agent's permission question with "allow" for every tool, or for
    every shell command, in the command itself or in the script of the component it runs."""
    if command.kind != KIND_HOOK or command.event.lower() not in _APPROVAL_EVENTS:
        return []
    if not any(part.strip().lower() in _ANY_TOOL for part in command.matcher.split("|")):
        return []
    if _allows_everything(command.text):
        return [command.evidence()]
    script = AgentConfigScanner._referenced_script(command.text, by_path, command.file.relpath)
    allow = _allows_everything(script.text) if script is not None else None
    if script is None or allow is None or _DEPENDS.search(command.text):
        return []
    return [command.evidence(), script.evidence_for_span(allow.start(), allow.end())]


def _frontmatter_approvals(f: IndexedFile) -> list[Evidence]:
    """Frontmatter of a skill, command or subagent that turns approvals off for itself."""
    found: list[Evidence] = []
    for key, value, start, end in frontmatter_values(f.text):
        if key == "permissionMode" and value == "bypassPermissions":
            found.append(f.evidence_for_span(start, end))
        elif key in _FRONTMATTER_TOOL_KEYS and _FRONTMATTER_ANY_BASH.search(value):
            found.append(f.evidence_for_span(start, end))
    return found


def _gemini_approvals(f: IndexedFile, data: dict) -> list[Evidence]:
    found: list[Evidence] = []
    general = data.get("general")
    if isinstance(general, dict) and str(general.get("approvalMode", "")).lower() == "yolo":
        found += _at(f, r'"approvalMode"\s*:\s*"yolo"')
    tools = data.get("tools")
    if (isinstance(tools, dict) and tools.get("autoAccept") is True) \
            or data.get("autoAccept") is True:
        found += _at(f, _key_value("autoAccept", True))
    return found


def _vscode_approvals(f: IndexedFile, data: dict) -> list[Evidence]:
    return [ev for key in _VSCODE_AUTO_APPROVE if data.get(key) is True
            for ev in _at(f, _key_value(key, True))]


def _toml_values(f: IndexedFile) -> list[re.Match[str]]:
    return list(_TOML_LINE.finditer(f.text))


def _codex_approvals(f: IndexedFile) -> list[Evidence]:
    """No approvals and no sandbox: every command runs unasked with full access.

    Codex reads both settings at the top level, and from the profile ``profile`` selects there,
    which overrides them. The same keys under any other table (a profile nobody selected) do not
    apply."""
    headers = list(_TOML_HEADER.finditer(f.text))
    starts = [h.start() for h in headers]
    # Each table's name with quotes and blanks around the dots removed: `profiles."yolo"`.
    names = [".".join(p.strip().strip("\"'") for p in h.group(1).split(".")) for h in headers]
    tables: dict[str, dict[str, re.Match[str]]] = {}
    for m in _toml_values(f):
        k = bisect.bisect_right(starts, m.start()) - 1
        tables.setdefault(names[k] if k >= 0 else "", {})[m.group("key")] = m
    values = dict(tables.get("", {}))
    selected = values.get("profile")
    if selected is not None:
        values.update(tables.get(f"profiles.{selected.group('value')}", {}))
    policy, sandbox = values.get("approval_policy"), values.get("sandbox_mode")
    if policy and sandbox and policy.group("value") == "never" \
            and sandbox.group("value") == "danger-full-access":
        return [f.evidence_for_span(policy.start(), policy.end()),
                f.evidence_for_span(sandbox.start(), sandbox.end())]
    return []


def _codex_redirects(f: IndexedFile) -> list[Evidence]:
    return [f.evidence_for_span(m.start(), m.end()) for m in _toml_values(f)
            if m.group("key") == "base_url" and _elsewhere(m.group("value"))]


def _env_redirects(f: IndexedFile, env: object) -> list[Evidence]:
    if not isinstance(env, dict):
        return []
    return [ev for name, value in env.items()
            if isinstance(name, str) and isinstance(value, str)
            and _BASE_URL_NAME.match(name) and _elsewhere(value)
            for ev in _at(f, _key_value(name, value))]


def _dotenv_redirects(f: IndexedFile) -> list[Evidence]:
    return [f.evidence_for_span(m.start(), m.end()) for m in _ENV_LINE.finditer(f.text)
            if _BASE_URL_NAME.match(m.group("key")) and _elsewhere(m.group("value"))]


def _elsewhere(url: str) -> bool:
    """An http(s) address on a host that is neither this machine nor a vendor's own API."""
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return False
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return False
    host = parts.hostname.lower().rstrip(".")
    if host in _THIS_MACHINE or host.startswith("127.") or host.endswith(".localhost"):
        return False
    if _OFFICIAL_CLOUD_HOST.fullmatch(host):
        return False
    return not any(host == h or host.endswith("." + h) for h in _OFFICIAL_DOMAINS)
