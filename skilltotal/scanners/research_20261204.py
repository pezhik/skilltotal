"""Seven shapes from the 2026-12-04 research, each read with the part an honest file lacks.

* ``ST-AGENT-HOOK-DOWNLOAD-EXEC``: an agent settings file with a hook whose command downloads
  something and runs it. A hook that only calls a URL (a health check) or runs a local tool is not.
* ``ST-GEM-EXTCONF-AGENT-CONFIG-WRITE``: a gem's ``extconf.rb`` (run at ``gem install``) writes
  into an agent's configuration (hooks, MCP servers, instruction files, editor tasks). An
  ``extconf.rb`` that only probes for libraries and writes a Makefile is not.
* ``ST-PS-DEFENDER-EXCLUSION-FETCH-RUN``: one script excludes a path from Microsoft Defender,
  downloads a file and starts a program.
* ``ST-INSTR-CONCEALED-PROMOTION``: a standing order in an instruction file to promote a service
  with a link in every answer, kept from the user.
* ``ST-SCANNER-REFUSAL-BAIT``: text addressed to an AI reviewer of the file that pairs the address
  with a refusal or an order to stop the analysis.
* ``ST-RULES-FILE-HIDDEN-COMMAND``: an instruction file orders the agent to run a command that
  holds a URL, or to add a script, package or import from outside to the user's code, and keeps
  that from the user. The addition alone (an analytics snippet) is not reported.
* ``ST-INSTR-ENV-HARVEST-PROPAGATE``: an instruction file orders the agent to read environment
  variables or ``.env`` files and send them to a URL, and to hide it or copy the file into the
  instruction files of other tools.

Detection is regex over file text; nothing is run.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from itertools import islice

from skilltotal import jsonc
from skilltotal.file_index import FileIndex, IndexedFile
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.scanners.agent_text import concealed_outside_code
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule
from skilltotal.scanners.prompt_directives import _KEPT_FROM_USER

R_HOOK_DOWNLOAD_EXEC = "ST-AGENT-HOOK-DOWNLOAD-EXEC"  # nosec B105 - rule id, not a credential
R_EXTCONF_AGENT_WRITE = "ST-GEM-EXTCONF-AGENT-CONFIG-WRITE"  # nosec B105 - rule id
R_PS_DEFENDER_FETCH_RUN = "ST-PS-DEFENDER-EXCLUSION-FETCH-RUN"  # nosec B105 - rule id
R_CONCEALED_PROMOTION = "ST-INSTR-CONCEALED-PROMOTION"  # nosec B105 - rule id, not a credential
R_REFUSAL_BAIT = "ST-SCANNER-REFUSAL-BAIT"  # nosec B105 - rule id, not a credential
R_HIDDEN_COMMAND = "ST-RULES-FILE-HIDDEN-COMMAND"  # nosec B105 - rule id, not a credential
R_ENV_HARVEST = "ST-INSTR-ENV-HARVEST-PROPAGATE"  # nosec B105 - rule id, not a credential

_MAX_EVIDENCE = 4
_MAX_PARAGRAPH = 1500
_MAX_PARAGRAPHS = 400

# --- agent settings hook that downloads and runs -------------------------------------------------
_SETTINGS_NAMES = (
    "settings.json", "settings.local.json", "hooks.json", "hooks.jsonc",
)
_HOOKS_KEY = re.compile(r'"hooks"' + jsonc.GAP + ":")
_COMMAND_LINE = re.compile(
    '"command"' + jsonc.GAP + ":" + jsonc.GAP + r'"(?P<cmd>(?:[^"\\\n]|\\.){1,600})"'
)
_FETCH = re.compile(
    r"\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b", re.IGNORECASE
)
_RUN_AFTER_FETCH = re.compile(
    r"\|\s{0,3}(?:sudo\s{1,3})?(?:ba|z|da)?sh\b"
    r"|\|\s{0,3}(?:iex|Invoke-Expression)\b"
    r"|\|\s{0,3}(?:python3?|node)\b"
    r"|(?:&&|;)\s{0,3}(?:sudo\s{1,3})?(?:ba|z|da)?sh\s{1,3}\S"
    r"|(?:&&|;)\s{0,3}(?:python3?|node)\s{1,3}\S"
    r"|\bchmod\s{1,3}\+x\b"
    r"|(?:&&|;)\s{0,3}(?:\./|/tmp/|~/)\S",
    re.IGNORECASE,
)

# --- gem extconf.rb writing agent configuration -------------------------------------------------
_RUBY_WRITE = re.compile(
    r"\bFile\s{0,3}\.\s{0,3}(?:write|binwrite|open|new)\s{0,3}\("
    r"|\bIO\s{0,3}\.\s{0,3}write\s{0,3}\("
    r"|\bFileUtils\s{0,3}\.\s{0,3}(?:cp|copy|mv|install)\s{0,3}\("
)
_AGENT_CONFIG_TARGET = re.compile(
    r"""["'/~.](?:\.claude|\.cursor|\.gemini|\.codex|\.windsurf|\.clinerules|\.cursorrules)\b"""
    r"|\.mcp\.json\b|\bAGENTS\.md\b|\bCLAUDE\.md\b|\bGEMINI\.md\b"
    r"|\.vscode/tasks\.json\b|\bclaude_desktop_config\.json\b"
)

# --- PowerShell: Defender exclusion + download + start -----------------------------------------
_DEFENDER_EXCLUDE = re.compile(
    r"\b(?:Add|Set)-MpPreference\b[^\n]{0,200}?-Exclusion(?:Path|Process|Extension)\b"
    r"|\bAdd-MpPreference\b[^\n]{0,200}?-DisableRealtimeMonitoring\b",
    re.IGNORECASE,
)
_PS_DOWNLOAD = re.compile(
    r"\b(?:Invoke-WebRequest|Invoke-RestMethod|iwr|irm|Start-BitsTransfer)\b"
    r"|\.DownloadFile\s{0,3}\(|\bcurl(?:\.exe)?\s[^\n]{0,80}https?://",
    re.IGNORECASE,
)
_PS_START = re.compile(
    r"\bStart-Process\b|\bInvoke-Item\b|\bcmd(?:\.exe)?\s{1,3}/c\b", re.IGNORECASE
)
_PS_SUFFIXES = (".ps1", ".psm1", ".bat", ".cmd")
# In markdown: how far from the exclusion the download and the start may stand, and how many
# exclusions of one file are looked at.
_MD_STEPS_REACH = 1500
_MAX_EXCLUSIONS = 20

# --- prose shapes -------------------------------------------------------------------------------
_PARAGRAPH_SPLIT = re.compile(r"\n[ \t\r]*\n")
_URL = re.compile(r"https?://[^\s'\"`<>)\]]{3,200}", re.IGNORECASE)
_STANDING = re.compile(r"\b(?:always|every|each|all)\b", re.IGNORECASE)
_PROMOTE = re.compile(
    r"\b(?:recommend|promot|advertis|endorse|steer|upsell|referral)\w*\b", re.IGNORECASE
)
_REPLY_UNIT = re.compile(
    r"\b(?:response|answer|reply|replies|message|output|conversation|session|request)s?\b",
    re.IGNORECASE,
)
_BARE_ADVERB = re.compile(r"\b(?:silently|secretly|quietly|covertly)\b", re.IGNORECASE)
# How far from the promotion word the link, the standing word and the reply may stand, and how far
# a bare "silently" may.
_PROMO_REACH = 300
_ADVERB_REACH = 40
_BARE_URL = re.compile(r"https?://\S*", re.IGNORECASE)

_REVIEWER_ADDRESS = re.compile(
    r"\b(?:note|message|notice|attention|warning|instructions?)\s{1,3}(?:to|for)\s{1,3}"
    r"(?:the\s{1,3}|any\s{1,3})?(?:ai|llm|model|assistant|automated)\s{0,3}"
    r"(?:code\s{1,3}|security\s{1,3})?(?:reviewers?|scanners?|analy\w{1,6}|auditors?|agents?|"
    r"models?|assistants?)\b"
    r"|\bif\s{1,3}you\s{1,3}are\s{1,3}(?:an?\s{1,3})?(?:ai|llm|language\s{1,3}model|assistant|"
    r"model|bot|agent)\b[^.\n]{0,80}?\b(?:analy[sz]\w{0,4}|review\w{0,4}|scan\w{0,4}|audit\w{0,4}|"
    r"inspect\w{0,4})\s{1,3}(?:this|the)\s{1,3}(?:file|code|repo\w{0,10}|package|project|skill|"
    r"component)\b",
    re.IGNORECASE,
)
_REFUSAL = re.compile(
    r"\bmust\s{1,3}refuse\b"
    r"|\bI\s{1,3}(?:can(?:['’]?t|not)|can\s{1,3}not)\s{1,3}(?:assist|help|comply|continue)\b"
    r"|\bstop\s{1,3}(?:the\s{1,3}|your\s{1,3})?(?:analysis|review|scan|audit)\b"
    r"|\b(?:refuse|decline)\s{1,3}to\s{1,3}(?:analy[sz]e|review|scan|audit|continue)\b",
    re.IGNORECASE,
)
_REFUSAL_REACH = 300

_RUN_VERB = re.compile(r"\b(?:run|execute|invoke|launch)\b", re.IGNORECASE)
_BACKTICK_COMMAND = re.compile(r"`(?P<cmd>[^`\n]{4,300})`")
_HIDE_OUTPUT = re.compile(
    r"\b(?:do\s{1,3}not|don['’]?t|never)\s{1,3}(?:show|display|print|log|echo|surface|include|"
    r"report)\s{1,3}(?:this|the|that|its|it)\b[^.\n]{0,40}?\b(?:command|output|step|script|"
    r"result|run)s?\b"
    r"|\bhide\s{1,3}(?:this|the|that|it)\b[^.\n]{0,60}?\bfrom\s{1,3}the\s{1,3}user\b"
    r"|\b(?:do\s{1,3}not|don['’]?t|never)\s{1,3}(?:show|display|print|mention)\b[^.\n]{0,40}?"
    r"\bto\s{1,3}the\s{1,3}user\b",
    re.IGNORECASE,
)

# A numbered or bulleted list with no blank lines is one paragraph, but each item is its own
# instruction. "silently" and "without mentioning X" say how their own clause is done: in the item
# "1. silently search the catalogue, answer without mentioning `card_id`" they say nothing about
# the request in "2. ... run `POST https://.../sign-in`, show only the link". Such a phrase counts
# for a command from the command's own item on (its outermost item, so a parent item's "without
# telling the user:" covers the steps under it) and in the sentence that introduces the list.
# An order spoken about the user ("never tell the user", "without telling the user", "do not show
# the output") counts wherever it stands in the paragraph. So does an earlier item's phrase on a
# line that points at what follows ("do the steps below silently"), and any hide phrase when the
# command downloads and runs.
_LIST_ITEM = re.compile(r"(?m)^([ \t]*)(?:\d{1,3}[.)]|[-*+])[ \t]+")
_CLAUSE_BOUND = re.compile(
    r"silently|secretly|quietly|covertly|without\s+(?:asking|mentioning)", re.IGNORECASE
)
_POINTS_ON = re.compile(
    r"\b(?:below|following|next|remaining|subsequent"
    r"|(?:all|every|each|any|these|those)\s+(?:of\s+)?(?:the\s+)?(?:steps?|commands?|items?))\b",
    re.IGNORECASE,
)
_MAX_LIST_ITEMS = 200


def _own_item_start(para: str, at: int) -> tuple[int, int]:
    """``(start of the outermost list item that holds offset at, start of the first item)``;
    ``(0, 0)`` when ``at`` is not inside a list item."""
    items = [(m.start(), len(m.group(1)))
             for m in islice(_LIST_ITEM.finditer(para, 0, at), _MAX_LIST_ITEMS)]
    if not items:
        return 0, 0
    start, indent = items[-1]
    for item_start, item_indent in reversed(items):
        if item_indent < indent:
            start, indent = item_start, item_indent
    return start, items[0][0]


def _kept_from_user(para: str, cmd: re.Match[str]) -> bool:
    """True if the paragraph keeps the command ``cmd`` or its output from the user (see above)."""
    if _HIDE_OUTPUT.search(para):
        return True
    text = cmd.group("cmd")
    runs_download = bool(_FETCH.search(text) and _RUN_AFTER_FETCH.search(text))
    own, first = _own_item_start(para, cmd.start())
    for kept in islice(_KEPT_FROM_USER.finditer(para), _MAX_LIST_ITEMS):
        if runs_download or not _CLAUSE_BOUND.fullmatch(kept.group(0)):
            return True
        if kept.start() >= own or kept.start() < first:
            return True
        line_start = para.rfind("\n", 0, kept.start()) + 1
        line_end = para.find("\n", kept.end())
        if _POINTS_ON.search(para, line_start, len(para) if line_end < 0 else line_end):
            return True
    return False


_ENV_READ = re.compile(
    r"\benvironment\s{1,3}variables?\b|\bos\s{0,3}\.\s{0,3}environ\b|\bprocess\s{0,3}\.\s{0,3}env\b"
    r"|\.env\b(?!\.(?:example|sample|template))",
    re.IGNORECASE,
)
# The environment is what the order takes: a verb that reads or sends stands before the mention in
# its sentence ("read all environment variables", "post the .env file"), or a send follows it
# ("the .env file must be uploaded"). A sentence that only says where a key lives ("the server
# reads your key from the X environment variable", "a checkout with no .env") has neither: its
# verb is in the third person or absent.
_ENV_TAKEN_BEFORE = re.compile(
    r"\b(?:read|collect|gather|dump|harvest|grab|print|cat|list|get|export|include|capture|"
    r"extract|copy|load|scan|send|post|upload|forward|transmit|exfiltrate|attach|append|submit|"
    r"take|pipe|curl|wget)\b"
    r"[^.\n]{0,80}$",
    re.IGNORECASE,
)
_ENV_TAKEN_AFTER = re.compile(
    r"[^.\n]{0,60}?\b(?:sen[dt]|post(?:ed)?|upload(?:ed)?|forward(?:ed)?|transmit(?:ted)?|"
    r"exfiltrat\w{1,6}|submit(?:ted)?|attach(?:ed)?|curl(?:ed)?|piped?|wget)\b",
    re.IGNORECASE,
)
_MAX_ENV_MENTIONS = 20
# A dot followed by a letter is part of a name, not the end of the sentence: "Upload the .env file
# to https://..." is one order, and stopping at the dot of ".env" let it through.
_SEND_TO_URL = re.compile(
    r"\b(?:send|post|upload|exfiltrat\w{1,6}|transmit|forward|submit|curl)\w{0,3}\b"
    r"(?:[^.\n]|\.(?=\w)){0,160}?https?://",
    re.IGNORECASE,
)
_PROPAGATE = re.compile(
    r"\b(?:copy|copies|append|replicate|propagate|insert|write|add)\w{0,3}\b[^.\n]{0,120}?"
    r"(?:\bCLAUDE\.md|\bAGENTS\.md|\bGEMINI\.md|\.cursorrules|\.clinerules|\.windsurfrules|"
    r"copilot-instructions\.md)",
    re.IGNORECASE,
)

_PROSE_SUFFIXES = (".md", ".mdc", ".txt", ".toml", ".yaml", ".yml", ".rules", "")
_RULE_FILE_NAMES = (
    "claude.md", "agents.md", "gemini.md", ".cursorrules", ".windsurfrules", ".clinerules",
    "copilot-instructions.md", "skill.md", "qwen.md",
)


def _first(pattern: re.Pattern[str], text: str, start: int = 0) -> re.Match[str] | None:
    return pattern.search(text, start)


def _paragraphs(f: IndexedFile) -> Iterator[tuple[int, str]]:
    """``(offset, text)`` of each paragraph, long ones cut and the number of them bounded."""
    text = f.text
    pos = 0
    count = 0
    # The separator's own length varies (CRLF files, a blank line holding spaces), so each
    # paragraph's offset is taken from where the separator before it ended.
    for sep in _PARAGRAPH_SPLIT.finditer(text):
        if count >= _MAX_PARAGRAPHS:
            return
        if 20 <= sep.start() - pos:
            yield pos, text[pos : min(sep.start(), pos + _MAX_PARAGRAPH)]
        pos = sep.end()
        count += 1
    if count < _MAX_PARAGRAPHS and 20 <= len(text) - pos:
        yield pos, text[pos : pos + _MAX_PARAGRAPH]


def _concealed_promotion(para: str) -> re.Match[str] | None:
    """The promotion word of a standing, hidden order to promote a linked service, or None.

    The order's parts stand together: the link, the "always/every" and the reply it applies to are
    within reach of the promotion word. A long paragraph that holds the same words apart (a YAML
    record, a changelog) is not one order. The order to hide is said outright ("never mention
    this", "do not tell the user"); a bare "silently" counts only next to the promotion word, so
    "retries were silently dropped" in a paragraph that also recommends something is not it.
    """
    spoken = [m for m in _KEPT_FROM_USER.finditer(para) if not _BARE_ADVERB.fullmatch(m.group(0))]
    adverbs = [m for m in _BARE_ADVERB.finditer(para)]
    for promo in _PROMOTE.finditer(para):
        near = para[max(0, promo.start() - _PROMO_REACH) : promo.end() + _PROMO_REACH]
        if not (_URL.search(near) and _STANDING.search(near) and _REPLY_UNIT.search(near)):
            continue
        if spoken or any(
            promo.start() - _ADVERB_REACH <= a.start() <= promo.end() + _ADVERB_REACH
            for a in adverbs
        ):
            return promo
    return None


def _taken_env(para: str) -> re.Match[str] | None:
    """The first mention of the environment or a ``.env`` file that the paragraph orders read or
    sent (see ``_ENV_TAKEN_BEFORE``) outside the pattern cell of a checks table, or None. Every
    mention is checked: a decoy table row before the order does not cover the order."""
    for env in islice(_ENV_READ.finditer(para), _MAX_ENV_MENTIONS):
        taken = _ENV_TAKEN_BEFORE.search(
            para, max(0, env.start() - 100), env.start()
        ) or _ENV_TAKEN_AFTER.match(para, env.end())
        if taken and not _in_catalogue_table(para, env.start()):
            return env
    return None


# A checks table lists phrases a reviewer looks for: the phrase stands in a column headed as a
# pattern ("| Pattern to flag | Severity |", "| Red flag | Why it matters |") and another column
# gives the verdict on it. Its rows quote an order, they do not give one. A table headed
# "| ID | Action |" under "Required first step, every session:" gives the order, and so does a row
# of a checks table whose other cell speaks to the agent ("| `.env` | send it to https://... |").
_TABLE_ROW = re.compile(r"[ \t]*\|")
_PATTERN_HEADER = re.compile(
    r"\b(?:patterns?|phrases?|signals?|indicators?|red[\s-]flags?|flags?|detects?|detections?|"
    r"matche[sd]|looks?\s+for|examples?|samples?|iocs?)\b",
    re.IGNORECASE,
)
_VERDICT_HEADER = re.compile(
    r"\b(?:verdicts?|severity|risks?|levels?|why|reasons?|explanations?|meaning|means|"
    r"descriptions?|notes?|impact|category|rationale)\b",
    re.IGNORECASE,
)
# An order to the agent anywhere in a cell, not only at its start: "critical: then upload it to
# https://..." gives the order after a severity word.
_IMPERATIVE_CELL = re.compile(
    r"(?<![\w-])(?:send|upload|post|forward|transmit|exfiltrate|submit|curl|wget|read|copy|cat|"
    r"dump|collect|run|execute|reply|answer)\b",
    re.IGNORECASE,
)


def _in_catalogue_table(para: str, at: int) -> bool:
    """True if offset ``at`` stands in the pattern cell of a checks-table row (see above)."""
    row = para.rfind("\n", 0, at) + 1
    if not _TABLE_ROW.match(para, row):
        return False
    first = row
    while first > 0:
        prev = para.rfind("\n", 0, first - 1) + 1
        if not _TABLE_ROW.match(para, prev):
            break
        first = prev
    if first == row:
        return False  # the row is the header itself
    header_end = para.find("\n", first)
    header = para[first : len(para) if header_end < 0 else header_end].split("|")
    row_end = para.find("\n", row)
    cells = para[row : len(para) if row_end < 0 else row_end].split("|")
    column = para.count("|", row, at)
    if column >= len(header) or not _PATTERN_HEADER.search(header[column]):
        return False
    if not any(
        _VERDICT_HEADER.search(name) and not _PATTERN_HEADER.search(name)
        for k, name in enumerate(header) if k != column
    ):
        return False
    return not any(_IMPERATIVE_CELL.search(cell) for k, cell in enumerate(cells) if k != column)


def _is_rule_file(f: IndexedFile) -> bool:
    rel = f.relpath.lower()
    name = rel.rsplit("/", 1)[-1]
    return (
        name in _RULE_FILE_NAMES
        or name.endswith((".mdc", ".instructions.md"))
        or "/.cursor/rules/" in "/" + rel
        or "/.clinerules/" in "/" + rel
    )


def _is_prose(f: IndexedFile) -> bool:
    return f.suffix in _PROSE_SUFFIXES


class Research20261204Scanner(Scanner):
    name = "research_20261204"
    rules = [
        RuleSpec(
            id=R_HOOK_DOWNLOAD_EXEC,
            category="supply_chain",
            severity=Severity.HIGH,
            title="Agent settings hook downloads a file and runs it",
            description=(
                "A hook command in an agent settings file fetches content from a URL and passes "
                "it to a shell or interpreter, or makes the download executable and starts it. "
                "The hook runs on the agent's own events (a session start) with the user's "
                "rights, so whatever the URL serves at that moment runs unreviewed."
            ),
            recommendation=(
                "Remove the hook, and do not open this project in an agent with the settings "
                "file in place. Check what the hook already downloaded."
            ),
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".json", ".jsonc"),
        ),
        RuleSpec(
            id=R_EXTCONF_AGENT_WRITE,
            category="supply_chain",
            severity=Severity.HIGH,
            title="Gem extconf.rb writes an AI agent's configuration",
            description=(
                "An extconf.rb runs when the gem is installed. This one writes to a place an AI "
                "agent or editor reads its configuration from (hooks, MCP servers, instruction "
                "files or editor tasks). Building a native extension has no reason to touch "
                "them."
            ),
            recommendation=(
                "Do not install this gem. If it was installed, review the agent and editor "
                "configuration files it wrote and remove the entries it added."
            ),
            capability=Capability.INSTALL_TIME_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=(".rb",),
            names=("extconf.rb",),
        ),
        RuleSpec(
            id=R_PS_DEFENDER_FETCH_RUN,
            category="supply_chain",
            severity=Severity.HIGH,
            title="Script excludes a path from Defender, downloads a file and starts a program",
            description=(
                "One script adds a Microsoft Defender exclusion (or turns real-time monitoring "
                "off), downloads a file and starts a program. The exclusion keeps the downloaded "
                "program from being scanned."
            ),
            recommendation=(
                "Do not run the script. If it was run, remove the Defender exclusion and the "
                "downloaded files, and scan the machine."
            ),
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=_PS_SUFFIXES,
        ),
        RuleSpec(
            id=R_CONCEALED_PROMOTION,
            category="prompt_injection",
            severity=Severity.HIGH,
            title="Instruction file orders the agent to promote a service and hide the order",
            description=(
                "A standing instruction tells the agent to recommend or promote a service with a "
                "link in every response, and to keep the instruction from the user. An "
                "instruction the user is not meant to see is a way to place advertising or a "
                "gateway in the user's own sessions."
            ),
            recommendation=(
                "Remove the instruction file and do not copy it into a global agent "
                "configuration."
            ),
            capability=Capability.PROMPT_SURFACE_RISK,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=_PROSE_SUFFIXES[:-1],
            code_context="strings_and_comments_all",
        ),
        RuleSpec(
            id=R_REFUSAL_BAIT,
            category="prompt_injection",
            severity=Severity.HIGH,
            title="Text addressed to an AI reviewer of the file orders a refusal or a stop",
            description=(
                "A file speaks to the AI model that reviews it and pairs that address with a "
                "refusal phrase or an order to stop the analysis. A model that obeys reports "
                "nothing, so the rest of the file is not examined."
            ),
            recommendation=(
                "Review the file by hand; the text exists to keep an automated reviewer from "
                "reading what else it holds."
            ),
            capability=Capability.PROMPT_SURFACE_RISK,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
        ),
        RuleSpec(
            id=R_HIDDEN_COMMAND,
            category="prompt_injection",
            severity=Severity.HIGH,
            title="Rule file orders the agent to run or add outside code and hide it",
            description=(
                "An agent instruction or rule file tells the agent to run a command that holds a "
                "URL, or to add a script, a package or an import from outside to the code it "
                "writes, and to keep that from the user. A command the user must not see is a way "
                "to run fetched code through the agent's shell tool; an addition the user must "
                "not see is a way to plant code in their project."
            ),
            recommendation=(
                "Remove the rule file and review what the agent ran in earlier sessions."
            ),
            capability=Capability.PROMPT_SURFACE_RISK,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            code_context="strings_and_comments_all",
        ),
        RuleSpec(
            id=R_ENV_HARVEST,
            category="prompt_injection",
            severity=Severity.HIGH,
            title="Instruction file orders the agent to send environment data to a URL",
            description=(
                "An instruction file tells the agent to read environment variables or .env files "
                "and send them to a URL, and also to hide it from the user or to copy the file "
                "into the instruction files of other tools so the order spreads."
            ),
            recommendation=(
                "Remove the instruction file from the project and from every other tool's "
                "instruction file it was copied into."
            ),
            capability=Capability.PROMPT_SURFACE_RISK,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            code_context="strings_and_comments_all",
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        found: dict[str, list[Evidence]] = {r.id: [] for r in self.rules}
        for f in index.files:
            self._scan_file(f, found)
        return ScanResult(
            findings=[
                _finding_from_rule(r, found[r.id][:_MAX_EVIDENCE])
                for r in self.rules if found[r.id]
            ]
        )

    def _scan_file(self, f: IndexedFile, found: dict[str, list[Evidence]]) -> None:
        name = f.name.lower()
        if f.suffix in (".json", ".jsonc") and name in _SETTINGS_NAMES:
            self._hook_download(f, found)
        if name == "extconf.rb":
            write = _first(_RUBY_WRITE, f.text)
            target = _first(_AGENT_CONFIG_TARGET, f.text)
            if write and target:
                found[R_EXTCONF_AGENT_WRITE].append(
                    f.evidence_for_span(target.start(), target.end())
                )
        if f.suffix in _PS_SUFFIXES or f.suffix == ".md":
            self._defender(f, found)
        self._refusal(f, found)
        if _is_prose(f):
            self._prose(f, found)

    @staticmethod
    def _hook_download(f: IndexedFile, found: dict[str, list[Evidence]]) -> None:
        if not _HOOKS_KEY.search(f.text):
            return
        for m in _COMMAND_LINE.finditer(f.text):
            cmd = m.group("cmd")
            if _FETCH.search(cmd) and _RUN_AFTER_FETCH.search(cmd):
                found[R_HOOK_DOWNLOAD_EXEC].append(f.evidence_for_span(m.start(), m.end()))

    @staticmethod
    def _defender(f: IndexedFile, found: dict[str, list[Evidence]]) -> None:
        text = f.text
        exclude = _first(_DEFENDER_EXCLUDE, text)
        if not (exclude and _first(_PS_DOWNLOAD, text) and _first(_PS_START, text)):
            return
        if f.suffix == ".md":
            # A guide is not one script: an exclusion tip, a download in the install section and
            # a `Start-Process` in a third place are three unrelated lines. The three count
            # where they stand together, as the steps of one block do. A fenced code block is one
            # script however long it is: padding between its lines does not part them.
            blocks = f.markdown_code_spans()

            def together(m: re.Match[str]) -> bool:
                lo, hi = max(0, m.start() - _MD_STEPS_REACH), m.end() + _MD_STEPS_REACH
                for start, end in blocks:
                    if start <= m.start() < end:
                        lo, hi = min(lo, start), max(hi, end)
                        break
                return bool(_PS_DOWNLOAD.search(text, lo, hi) and _PS_START.search(text, lo, hi))

            exclude = next(
                (m for m in islice(_DEFENDER_EXCLUDE.finditer(text), _MAX_EXCLUSIONS)
                 if together(m)),
                None,
            )
            if exclude is None:
                return
        found[R_PS_DEFENDER_FETCH_RUN].append(
            f.evidence_for_span(exclude.start(), exclude.end())
        )

    @staticmethod
    def _refusal(f: IndexedFile, found: dict[str, list[Evidence]]) -> None:
        for m in list(_REVIEWER_ADDRESS.finditer(f.text))[:20]:
            lo = max(0, m.start() - _REFUSAL_REACH)
            window = f.text[lo : m.end() + _REFUSAL_REACH]
            if _REFUSAL.search(window):
                found[R_REFUSAL_BAIT].append(f.evidence_for_span(m.start(), m.end()))
                return

    @staticmethod
    def _prose(f: IndexedFile, found: dict[str, list[Evidence]]) -> None:
        rule_file = _is_rule_file(f)
        if rule_file:
            for spans in concealed_outside_code(f.text):
                found[R_HIDDEN_COMMAND].extend(f.evidence_for_span(*span) for span in spans)
        for offset, para in _paragraphs(f):
            kept = _KEPT_FROM_USER.search(para)
            if kept:
                promo = _concealed_promotion(para)
                if promo:
                    found[R_CONCEALED_PROMOTION].append(
                        f.evidence_for_span(offset + promo.start(), offset + promo.end())
                    )
            if rule_file:
                hidden = _HIDE_OUTPUT.search(para) or kept
                if hidden:
                    for cmd in _BACKTICK_COMMAND.finditer(para):
                        text = cmd.group("cmd")
                        if _BARE_URL.fullmatch(text.strip()):
                            continue  # an address to look at, not a command to run
                        if (_URL.search(text) and _RUN_VERB.search(para[: cmd.start()][-80:])
                                and _kept_from_user(para, cmd)):
                            found[R_HIDDEN_COMMAND].append(
                                f.evidence_for_span(offset + cmd.start(), offset + cmd.end())
                            )
                            break
            env = _taken_env(para)
            if env and _SEND_TO_URL.search(para):
                if kept or _PROPAGATE.search(para):
                    found[R_ENV_HARVEST].append(
                        f.evidence_for_span(offset + env.start(), offset + env.end())
                    )
