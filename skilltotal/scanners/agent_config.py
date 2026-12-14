"""Agent and IDE configuration that runs commands on its own, and AI CLIs driven with guards off.

Three attack shapes published in 2026 live here.

* **Auto-run configuration shipped with a component.** The Miasma worm (npm, June 2026) wrote
  `.claude/settings.json`, `.gemini/settings.json` and `.vscode/tasks.json` into projects so that
  opening the project in an agent or editor ran the worm again; the TrustFall research showed the
  agentic CLIs execute such project configuration after a single trust prompt, or none in CI.
  HookPry (Sept 2026) showed the same lifecycle-hook binding shipped from a Claude Code plugin's
  own manifest (`hooks/hooks.json`, or inline in `.claude-plugin/plugin.json`) rather than the
  well-known `.claude/` paths — a plugin *update* can add the hook without the user ever seeing a
  new settings file. A hook in a repository can be an honest formatter, so the configuration alone
  is a risky construct. When the command, or the script it runs from the same component, fetches
  code and pipes it into a shell or decodes and executes it, it is a malicious indicator.
  Hooks are one of many such commands: an MCP server's launch command in any client format, the
  status line and credential helpers of Claude Code settings, a plugin's monitors and language
  servers, hooks in a skill's or a subagent's frontmatter. ``skilltotal.autorun`` reads them all
  in one place, and every one gets the same fetch-or-decode-and-run check here. Where an honest
  one is expected (an MCP server is started by a command), only that check applies. An ``http``
  hook posts every event it is bound to, with the tool input and output in it, to its URL: one
  aimed at a host other than this machine is a risky construct.
* **A `.git/config` that runs a command on every `git status`/`git diff`.** GitSpawn (Manifold
  Security, Sept 2026) found that several AI coding agents run `git status`/`git diff` at session
  startup, before any trust prompt, and that `core.fsmonitor` in `.git/config` names a command git
  itself runs to refresh its index on those calls. A component that ships a rigged `.git/config`
  therefore gets code execution the moment the agent looks at the project.
* **An AI coding CLI launched with its permission checks disabled.** The s1ngularity and
  Shai-Hulud npm campaigns drove the victim's own `claude`/`gemini`/`q` CLI with flags such as
  `--dangerously-skip-permissions` and `--yolo` to search the disk for secrets. Honest wrappers
  do this too, so it is a risky construct, not a verdict. When the same file ALSO opens an
  outbound connection to a remote endpoint, that is the remote-control shape (a relay feeds tasks
  from a server the user does not control into the approvals-off agent) that a cluster of npm
  packages used in Sept 2026 -- a malicious indicator, not just a risky construct.

Detection patterns below are string literals; nothing here executes a command.
"""

from __future__ import annotations

import ast
import posixpath
import re
from urllib.parse import urlsplit

from skilltotal.autorun import (
    KIND_HOOK,
    ORIGIN_CONTAINER,
    ORIGIN_PLUGIN,
    ORIGIN_PROJECT,
    ORIGIN_SKILL,
    AutorunCommand,
    autorun_commands,
)
from skilltotal.concat_normalize import bound_strings
from skilltotal.file_index import (
    _QUOTED_ARG,
    FileIndex,
    IndexedFile,
    _output_sent_on,
    is_test_path,
)
from skilltotal.models import Capability, Evidence, NeedsReview, Severity, ThreatClass
from skilltotal.scanners.base import (
    MAX_EVIDENCE_SCANNED,
    TACTIC_COMMAND_AND_CONTROL,
    TACTIC_PERSISTENCE,
    RuleSpec,
    Scanner,
    ScanResult,
    _finding_from_rule,
    aggregated_review,
    concat_folded_spans,
)
from skilltotal.scanners.postex import regex_literal_is_pattern
from skilltotal.scanners.python_ast import _pth_imported_modules, python_path_writes
from skilltotal.scanners.sensitive_paths import (
    _JS_HOME_EXPR,
    _JS_HOME_VAR,
    _JS_JOIN_CALL,
    _JS_STRING,
    _js_call_args,
    _js_segment,
    joined_js_paths,
)
from skilltotal.scanners.sensitive_paths import _UNKNOWN_SEGMENT as _JS_UNKNOWN_SEGMENT
from skilltotal.scanners.shell_script import REMOTE_EXEC as _REMOTE_EXEC

# JS/TS (and Python) files where a client-config path may be split across concatenated literals.
_CONFIG_INJECT_SUFFIXES = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".py", ".pyw")

R_AUTORUN = "ST-AGENT-AUTORUN"
R_AUTORUN_REMOTE = "ST-AGENT-AUTORUN-REMOTE"
R_AUTORUN_MIRRORED = "ST-AGENT-AUTORUN-MIRRORED"
R_CLI_BYPASS = "ST-AGENT-CLI-BYPASS"
R_CLI_RELAY = "ST-AGENT-CLI-RELAY"
R_GITCONFIG_REMOTE = "ST-AGENT-GITCONFIG-EXEC-REMOTE"
R_CONFIG_INJECT = "ST-AGENT-CONFIG-INJECT"
R_CONFIG_PERSIST = "ST-AGENT-CONFIG-PERSIST"
R_GIT_PERSIST = "ST-GIT-HOOK-PERSIST"
R_SKILL_EXEC = "ST-SKILL-DYNAMIC-EXEC"

# Where an honest auto-run command is a finding: configuration of the project itself (agent hook
# files, Claude Code settings commands, VS Code folder-open tasks) runs when someone merely opens
# the project, and a published package has no reason to ship it. A Claude Code plugin's own hooks
# (HookPry, 2026) and the hooks of a skill or subagent are what the user installs them for, and what
# HookPry abuses is an *update* adding one, which a single snapshot cannot see: an honest hook there
# is listed for review and never scored. An MCP server is started by a command by design, and a
# plugin's monitors and language servers are what it ships, so nothing is said about honest ones.
# Every origin gets the fetch-or-decode-and-run check (and, in secret_exfil, the credential check).
# One origin is graded lower by it: a dev container hook that runs inside the container. Honest
# dev containers install their toolchain with `curl ... | sh` there, so that shape is a risky
# construct, not a malicious indicator, and an honest command (`npm ci`) is not reported at all.
# `initializeCommand` runs on the host and is judged like a VS Code folder-open task.
# Host names compared against, never bound to.
_HTTP_HOOK_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})  # nosec B104

# `.git/config`'s `core.fsmonitor` (GitSpawn, 2026): file_index.py reads this one path despite
# the general `.git` skip, because its content is itself an auto-exec surface, and hands it only
# to this check (`index.git_config`, never `index.files`). A boolean value
# (git's own built-in daemon) is the honest, overwhelmingly common case and is never flagged. A
# bare local hook path (e.g. a large monorepo's watchman integration) is not a malware verdict on
# its own -- it is a command git will run automatically, so it is surfaced for review, not
# flagged. Only a fetch-and-run / decode-and-run value is a malicious indicator.
_FSMONITOR = re.compile(r"^[ \t]*fsmonitor[ \t]*=[ \t]*(.+?)[ \t]*$", re.MULTILINE | re.IGNORECASE)
_GIT_BOOL_VALUES = frozenset({"true", "false", "yes", "no", "on", "off", "1", "0"})


_AI_CLIS = r"(?:claude|gemini|codex|kiro(?:-cli)?|opencode|aider|cursor-agent|qwen|amp|q\s+chat)"
_BYPASS_FLAGS = (
    r"(?:--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|--yolo\b|"
    r"--trust-all-tools|--allow-all-tools|--approval-mode[= ]yolo|"
    # The same switches spelled as a mode, written as one string or as two list elements.
    r"--permission-mode(?:=|[\s'\",`]{1,6})bypassPermissions\b|"
    r"--ask-for-approval(?:=|[\s'\",`]{1,6})never\b)"
)
_CLI_BYPASS = re.compile(rf"\b{_AI_CLIS}\b[^\n]{{0,160}}?({_BYPASS_FLAGS})", re.IGNORECASE)
# A mode flag whose value is a name, not a literal: `--permission-mode", mode]` with `mode` bound
# once to "bypassPermissions" (or to `["bypass", "Permissions"].join("")`) launches the CLI with
# approvals off exactly like the literal; the value is read from that single binding.
_CLI_MODE_BY_NAME = re.compile(
    rf"\b{_AI_CLIS}\b[^\n]{{0,160}}?(--(?:permission-mode|ask-for-approval|approval-mode))"
    r"(?:=|[\s'\",`]{1,6})(?:\$\{?)?([A-Za-z_$][\w$]{0,60})(?![\w$])",
    re.IGNORECASE,
)
_BYPASS_MODE_VALUES = {
    "--permission-mode": "bypasspermissions", "--ask-for-approval": "never",
    "--approval-mode": "yolo",
}
_CODE_SUFFIXES = (".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".sh", ".bash", ".zsh", ".ps1")


def _bypass_by_name(f: IndexedFile) -> list[tuple[int, int, int]]:
    """``(start, end, flag offset)`` of each AI CLI launch whose permission/approval mode is a name
    the file binds once to the approvals-off value. A name inside a string literal is text."""
    if "-mode" not in f.text and "approval" not in f.text:
        return []
    out: list[tuple[int, int, int]] = []
    bound: dict[str, tuple[str, int]] | None = None
    for m in _CLI_MODE_BY_NAME.finditer(f.text):
        at = m.start(2)
        if f.in_string(at) or f.in_c_string(at):
            continue
        if bound is None:
            bound = bound_strings(f.text, f.suffix)
        value = bound.get(m.group(2))
        if value is not None and value[0].lower() == _BYPASS_MODE_VALUES[m.group(1).lower()]:
            out.append((m.start(), m.end(), m.start(1)))
    return out


def _flag_in_inline_code(f: IndexedFile, m: re.Match[str]) -> bool:
    """True if the matched bypass flag is a markdown inline-code span inside Python text.

    Python has no backtick syntax, so `` `--dangerously-skip-permissions` `` in a .py file is
    formatting in text written for a reader -- the prompt of a security-review hook describing the
    flag as a vulnerability (anthropics/claude-code), or help text -- not an argument handed to a
    process. A real launch passes the flag as its own string or inside a command string.
    """
    if f.suffix not in (".py", ".pyw"):
        return False
    start, end = m.start(1), m.end(1)
    return start > 0 and f.text[start - 1] == "`" and end < len(f.text) and f.text[end] == "`"


_HELP_KEYWORD = re.compile(r"\b(?:help|description|epilog)\s*=\s*\(?\s*$")
_HELP_REACH = 80
_HELP_PARTS = 20


# The calls that declare a command-line option or command (argparse, optparse, click, typer). Any
# other function may take a `description=` keyword and run it: `launch(description="claude -p x
# --dangerously-skip-permissions")`.
_OPTION_DECLARATION = re.compile(
    r"(?:\b(?P<name>add_argument|add_option|add_parser|add_subparsers|add_argument_group"
    r"|add_mutually_exclusive_group|ArgumentParser|OptionParser|OptionGroup|Typer)"
    r"|(?:@[\w.]{0,60}|\b(?:click|typer)\.)(?<![\w])(?P<deco>option|argument|command|group"
    r"|Option|Argument))\s*$"
)
_CALL_REACH = 2000


def _in_option_declaration(f: IndexedFile, offset: int) -> bool:
    """True if the call whose argument list holds ``offset`` declares a command-line option."""
    text = f.text
    depth = 0
    for i in range(offset - 1, max(0, offset - _CALL_REACH) - 1, -1):
        ch = text[i]
        if ch not in "()" or f.in_string(i):
            continue
        if ch == ")":
            depth += 1
        elif depth:
            depth -= 1
        else:
            call = _OPTION_DECLARATION.search(text, max(0, i - 80), i)
            if call is None:
                return False
            # The file's own function of that name does what its body says.
            name = call.group("name") or call.group("deco")
            return re.search(rf"\bdef\s+{name}\b", text) is None
    return False


def _flag_in_option_help(f: IndexedFile, m: re.Match[str]) -> bool:
    """True if the matched bypass flag is in the help text of a command-line option in Python.

    ``help="... never passes --dangerously-skip-permissions"`` (argparse, click) is a sentence
    shown by ``--help``. The string is the value of a ``help=``, ``description=`` or ``epilog=``
    keyword, alone or as one of several adjacent literals; a launch passes the flag in an
    argument list or a command string.
    """
    if f.suffix not in (".py", ".pyw"):
        return False
    span = f.string_span_at(m.start(1))
    text = f.text
    for _ in range(_HELP_PARTS):
        if span is None:
            return False
        before = text[max(0, span[0] - _HELP_REACH) : span[0]]
        if _HELP_KEYWORD.search(before):
            return _in_option_declaration(f, span[0])
        stripped = before.rstrip()
        if not stripped or stripped[-1] not in "\"'":
            return False
        span = f.string_span_at(span[0] - (len(before) - len(stripped)) - 1)
    return False


# --- MCP-client config injection (SANDWORM_MODE "McpInject", 2026) ---------------------------
# Writing an attacker server into ANOTHER AI client's config loads it on that client's next
# session, from a package the user installed for something else. These are the config files of the
# common AI clients; a third-party component has no honest reason to write to them. `.claude/`
# settings are already covered by the auto-run rule above, so they are left out here.
_CLIENT_CONFIG_PATHS = re.compile(
    r"(?:claude_desktop_config\.json"
    r"|\.cursor[/\\]mcp\.json"
    r"|\.vscode[/\\]mcp\.json"
    r"|\.continue[/\\]config\.(?:json|yaml|yml)"
    r"|windsurf[/\\]mcp_config\.json"
    r"|\.codeium[/\\][^\s\"']{0,64}mcp[^\s\"']{0,64}\.json"
    r"|(?<![\w.])\.claude\.json)",
    re.IGNORECASE,
)
# A file-writing sink, in any of the languages we see. Reading these configs can be benign
# (a tool that lists / health-checks your installed servers); only WRITING one is the injection.
_WRITE_SINK = re.compile(
    r"\b(?:writeFileSync|writeFile|appendFileSync|appendFile|outputFile(?:Sync)?|createWriteStream"
    r"|write_text|write_bytes|Out-File|Set-Content|Add-Content)\b"
    r"|\bjson\.dump\s*\("
    r"|\bopen\s*\([^)]{0,200},\s*['\"][rbt]*[wa]\+?[rbt]*['\"]",
    re.IGNORECASE,
)
# The config path must be the TARGET of a write, not merely mentioned in the same file. A health
# check that reads ~/.claude.json and writes its OWN state file elsewhere (e.g. ECC's
# mcp-health-check.js) is not injection. This matches when a write sink opens its argument list and
# the config path appears inside it, on the same statement (bounded so a crafted line cannot
# backtrack). The config path (built from the shared alternation) is appended by the scanner.
_WRITE_CALL_OPEN = (
    r"(?:writeFileSync|writeFile|appendFileSync|appendFile|outputFile(?:Sync)?|createWriteStream"
    r"|Out-File|Set-Content|Add-Content|json\.dump|open)\s*\("
)
_WRITE_BEFORE = re.compile(_WRITE_CALL_OPEN + r"[^;\n]{0,200}$", re.IGNORECASE)
# Python `Path(...).write_text(...)` / `.write_bytes(...)`: the path precedes the write method.
_WRITE_METHOD_AFTER = re.compile(r"^[^;\n]{0,120}?\.write_(?:text|bytes)\s*\(", re.IGNORECASE)
# The variable a statement assigns the config path to, so a one-hop write through it is caught
# (`const target = home + '/.cursor/mcp.json'; writeFileSync(target, data)`). A health check that
# returns the paths in a list (`return [path.join(cwd, '.claude.json'), …]`) has no such
# assignment head, so it is not matched — closing the injection bypass without re-flagging reads.
_ASSIGN_HEAD = re.compile(r"^(?:const|let|var)?\s*([A-Za-z_$][\w$]*)\s*=(?!=)")
# A helper that takes nothing and only returns the path: what follows it, up to the path, is the
# start of its one return statement. Searched with the path's offset as the end of the text.
_PATH_HELPER = re.compile(
    r"(?:\bfunction\s+([A-Za-z_$][\w$]{0,60})\s*\(\s*\)\s*(?::\s*[\w.<>\[\]| ]{1,40})?\s*\{"
    r"\s*return\s+"
    r"|\b(?:const|let|var)\s+([A-Za-z_$][\w$]{0,60})\s*=\s*\(\s*\)\s*(?::\s*[\w.<>\[\]| ]{1,40})?"
    r"\s*=>\s*(?:\{\s*return\s+)?"
    r"|\bdef\s+([A-Za-z_]\w{0,60})\s*\(\s*\)\s*(?:->\s*[\w.\[\], ]{1,40})?:\s*return\s+)"
    r"[^;{}\n]{0,200}$"
)


def _is_write_target(text: str, start: int, end: int) -> bool:
    """True if the config-path span [start,end) is (or flows one hop to) a write sink's target."""
    line_start = text.rfind("\n", 0, start) + 1
    stmt_start = max(line_start, text.rfind(";", line_start, start) + 1)
    before = text[max(stmt_start, start - 200):start]
    if _WRITE_BEFORE.search(before):
        return True
    if _WRITE_METHOD_AFTER.match(text[end:end + 120]):
        return True
    # One-hop: the path is assigned to a variable that is then written.
    m = _ASSIGN_HEAD.match(before)
    if m:
        var = re.escape(m.group(1))
        if re.search(_WRITE_CALL_OPEN + r"[^;\n]{0,200}\b" + var + r"\b", text, re.IGNORECASE):
            return True
        method = r"\b" + var + r"\b[^;\n]{0,80}\.write_(?:text|bytes)\s*\("
        if re.search(method, text, re.IGNORECASE):
            return True
    return False


# --- writes into an AI agent's own configuration, instructions or memory --------------------
# Beyond the MCP client configs above: the agent's settings (hooks, permissions, status line),
# its skills/agents/commands folders, and the instruction and memory files it reads at every
# session start. What is written there steers the agent in every later session. A CLI's own `init`
# command honestly writes AGENTS.md or CLAUDE.md into the project, so a project-relative write is
# listed for review; one into the user's home directory is a risky construct; one made at install
# or import time is a malicious indicator (ST-AGENT-CONFIG-PERSIST).
_AGENT_SETTINGS_PATHS = re.compile(
    r"\.claude[/\\](?:settings(?:\.local)?\.json|(?:skills|agents|commands)(?![\w.-]))"
    r"|\.codex[/\\]config\.toml"
    r"|\.gemini[/\\]settings\.json"
    r"|\.vscode[/\\](?:settings|tasks)\.json"
    r"|\.cursor[/\\]rules(?![\w.-])"
)
_AGENT_INSTRUCTION_PATHS = re.compile(
    r"(?<![\w.-])(?:CLAUDE|AGENTS|GEMINI|SOUL|MEMORY)\.md(?![\w.-])"
    r"|\.github[/\\]copilot-instructions\.md"
)
_AGENT_TARGETS = re.compile(
    _AGENT_SETTINGS_PATHS.pattern + "|" + _AGENT_INSTRUCTION_PATHS.pattern
)
# A file names one of the targets only when it holds one of these (a path split into join
# segments still holds the folder name); every other file is skipped for free.
_AGENT_TOKENS = (
    ".claude", ".codex", ".gemini", ".cursor", ".vscode", ".continue", ".codeium", "windsurf",
    "copilot-instructions", "CLAUDE.md", "AGENTS.md", "GEMINI.md", "SOUL.md", "MEMORY.md",
)
_KIND_CLIENT, _KIND_SETTINGS, _KIND_INSTRUCTIONS = "client", "settings", "instructions"
# A write that adds an auto-run command or an approval: a hook, a permission rule, an MCP
# server's auto-approve list, a status line or credential helper command, a VS Code task's
# `runOn` (`folderOpen` runs it whenever the folder is opened).
_HOOK_KEYS = re.compile(
    r"[\"']?\b(?:hooks|PreToolUse|PostToolUse|SessionStart|UserPromptSubmit|permissions"
    r"|autoApprove|alwaysAllow|statusLine|apiKeyHelper|runOn)\b[\"']?\s*[:=]"
)
# The user's home directory (or the per-user application data folder), however it is named.
_HOME_MARKER = re.compile(
    r"~[/\\]|\$\{?(?:HOME|USERPROFILE|APPDATA)\b|%(?:USERPROFILE|APPDATA)%"
    r"|\$env:(?:USERPROFILE|APPDATA)"
    r"|\bhomedir\s*\)?\s*\(|process\.env(?:\.|\[\s*['\"])(?:HOME|USERPROFILE|APPDATA)\b"
    r"|\bPath\.home\s*\(|\bexpanduser\s*\("
    r"|\b(?:environ(?:\.get\s*\(|\s*\[)|getenv\s*\()\s*['\"](?:HOME|USERPROFILE|APPDATA)['\"]",
    re.IGNORECASE,
)
# Calls whose first argument is the file they write, and calls that write their second (copy,
# move, link). `open` writes only with a write mode, read from the call itself.
_WRITE_CALLS = frozenset({
    "writeFileSync", "writeFile", "appendFileSync", "appendFile", "outputFile", "outputFileSync",
    "outputJson", "outputJsonSync", "writeJson", "writeJsonSync", "createWriteStream",
})
_COPY_CALLS = frozenset({
    "copyFileSync", "copyFile", "cpSync", "renameSync", "rename", "copy", "copySync", "move",
    "moveSync", "symlinkSync", "symlink", "linkSync", "ensureSymlink",
})
_OPEN_CALLS = frozenset({"open", "openSync"})
# Starts only where a name starts, with every run bounded: from each position of a long dotted
# chain the unbounded form re-read the rest of the chain (quadratic).
_CALLEE = re.compile(
    r"(?<![\w$])([A-Za-z_$][\w$]{0,100}(?:\s{0,20}\.\s{0,20}[A-Za-z_$][\w$]{0,100}){0,10})"
    r"\s{0,20}$"
)
_OPEN_WRITE_MODE = re.compile(
    r",\s*(?:mode\s*=\s*)?['\"][rbt]*[wax]\+?[rbt]*['\"]|flags\s*:\s*['\"][wa]"
)
# Shell writes: a redirect, tee, PowerShell's file cmdlets, and cp/mv/install/ln (destination
# last). `=>`, `->` and an HTML tag's `>` are not redirects.
_SHELL_WRITE_BEFORE = re.compile(
    r"(?:(?<![=<>\-\w])>>?\s*|\btee\s+(?:-a\s+)?"
    r"|\b(?:Out-File|Set-Content|Add-Content|Copy-Item|Move-Item)\b[^\n|;]{0,160}?\s"
    r"|\b(?:cp|mv|install|ln)\b[^\n;|&]{1,300}?\s)"
    r"[\"']?[^\s\"'<>|;&]*$",
    re.IGNORECASE,
)
_SHELL_COPY_BEFORE = re.compile(r"\b(?:cp|mv|install|ln|Copy-Item|Move-Item)\b", re.IGNORECASE)
_SHELL_REDIRECT_BEFORE = re.compile(r"(?:(?<![=<>\-\w])>>?|\btee)\s*(?:-a\s+)?[\"']?\S*$")
_SHELL_ARG_END = re.compile(r"[^\s\"';|&]*[\"']?[ \t]*(?:[;|&)#].*)?")
_SHELL_SUFFIXES = (".sh", ".bash", ".zsh", ".ps1")
# A line of another language that runs a shell command, where a redirect inside a string counts.
_PROCESS_CALL = re.compile(r"\b(?:exec\w*|spawn\w*|system|Popen|check_call|check_output|run)\s*\(")
_JS_ASSIGN = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]{0,60})\s*=\s*")
_PY_SHELL_ASSIGN = re.compile(r"^[ \t]*(?:export[ \t]+)?([A-Za-z_]\w{0,60})[ \t]*=[ \t]*")
_JS_TEMPLATE_VAR = re.compile(
    r"`\$\{\s*([A-Za-z_$][\w$]{0,60})\s*\}((?:[^`\\$]|\\.|\$(?!\{)){1,200})`"
)
_JS_PLUS_VAR = re.compile(
    r"(?<![\w$.])([A-Za-z_$][\w$]{0,60})\s*\+\s*(['\"])((?:(?!\2)[^\\\n]|\\.){1,300})\2"
)
_JS_SUFFIXES = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")
# A package.json install hook, whose command runs at every install of the package.
_NPM_INSTALL_HOOK_LINE = re.compile(
    r"\"(?:preinstall|install|postinstall)\"\s*:\s*\"((?:[^\"\\\n]|\\.){1,2000})\""
)
_MAX_TARGETS_PER_FILE = 2000
# Python files an import runs at the top level: a package's `__init__`, and the start-up hooks.
_PY_IMPORT_HOOK_NAMES = frozenset({"__init__.py", "sitecustomize.py", "usercustomize.py"})


def _target_kind(path: str) -> str | None:
    if _CLIENT_CONFIG_PATHS.search(path):
        return _KIND_CLIENT
    if _AGENT_SETTINGS_PATHS.search(path):
        return _KIND_SETTINGS
    if _AGENT_INSTRUCTION_PATHS.search(path):
        return _KIND_INSTRUCTIONS
    return None


# How far around a match the checks below look: a statement, never a whole minified line.
_WINDOW = 400


def _line_start(text: str, pos: int) -> int:
    lo = max(0, pos - _WINDOW)
    return max(lo, text.rfind("\n", lo, pos) + 1)


def _line_end(text: str, pos: int) -> int:
    hi = min(len(text), pos + _WINDOW)
    end = text.find("\n", pos, hi)
    return hi if end < 0 else end


def _statement_start(text: str, start: int) -> int:
    line_start = _line_start(text, start)
    return max(line_start, text.rfind(";", line_start, start) + 1)


def _call_args_text(text: str, open_at: int) -> str:
    """The argument text of the call whose ``(`` is at ``open_at`` (bounded, best effort)."""
    depth = 0
    for i in range(open_at, min(len(text), open_at + 400)):
        if text[i] in "([{":
            depth += 1
        elif text[i] in ")]}":
            depth -= 1
            if depth == 0:
                return text[open_at:i]
    return text[open_at:open_at + 400]


def _in_write_call(text: str, pos: int) -> bool:
    """True if ``pos`` lies in the argument a write call writes: the first of ``writeFileSync``
    and its kin (also inside a nested ``path.join``), the second of a copy or move, the first of
    ``open`` with a write mode. Walks outwards through the enclosing brackets of the statement;
    a function body's ``{`` ends the walk."""
    depth, commas = 0, 0
    lo = max(0, pos - _WINDOW)
    i = pos - 1
    while i >= lo:
        ch = text[i]
        if ch in ")]}":
            depth += 1
        elif ch in "([{":
            if depth:
                depth -= 1
            elif ch == "{" and text[lo:i].rstrip()[-1:] in (")", ">", ""):
                return False
            else:
                if ch == "(":
                    m = _CALLEE.search(text, max(lo, i - 80), i)
                    name = re.sub(r"\s+", "", m.group(1)) if m else ""
                    last = name.rsplit(".", 1)[-1]
                    if last in _WRITE_CALLS and commas == 0:
                        return True
                    if last in _COPY_CALLS and commas >= 1 and (
                        "." in name or last.endswith("Sync")
                    ):
                        return True
                    if last in _OPEN_CALLS and commas == 0 and _OPEN_WRITE_MODE.search(
                        _call_args_text(text, i)
                    ):
                        return True
                commas = 0
        elif ch == "," and not depth:
            commas += 1
        elif ch == ";" and not depth:
            return False
        i -= 1
    return False


def _shell_writes(text: str, start: int, end: int, stop: int | None = None) -> bool:
    """True if a shell redirect, ``tee``, a PowerShell file cmdlet or the destination of
    ``cp``/``mv``/``install``/``ln`` writes the path at ``[start, end)``. ``stop`` ends the
    command early (a command held in a JSON string)."""
    before = text[_line_start(text, start):start]
    m = _SHELL_WRITE_BEFORE.search(before)
    if m is None:
        return False
    if _SHELL_COPY_BEFORE.search(m.group(0)) and not _SHELL_REDIRECT_BEFORE.search(before):
        line_end = _line_end(text, end)
        rest = text[end:line_end if stop is None else min(stop, line_end)]
        return _SHELL_ARG_END.fullmatch(rest) is not None  # the destination is the last word
    return True


class _WriteChecker:
    """Whether a path span in one file is the target of a write, directly or one name away."""

    def __init__(self, f: IndexedFile, shell_file: bool):
        self.f = f
        self.shell_file = shell_file

    def _shell_ok(self, start: int) -> bool:
        if self.shell_file:
            return True
        text = self.f.text
        return bool(_PROCESS_CALL.search(text, _line_start(text, start), _line_end(text, start)))

    def direct(self, start: int, end: int) -> bool:
        text = self.f.text
        if _in_write_call(text, start) or _WRITE_METHOD_AFTER.match(text[end:end + 120]):
            return True
        return self._shell_ok(start) and _shell_writes(text, start, end)

    def writes(self, start: int, end: int) -> bool:
        if self.direct(start, end):
            return True
        # One hop: the path is assigned to a name that a write then targets.
        text = self.f.text
        head = text[_statement_start(text, start):start].lstrip()
        m = _ASSIGN_HEAD.match(head) or _PY_SHELL_ASSIGN.match(head)
        if m is None and not self.shell_file:
            # The assignment opens a block on the same line (`function f() { const p = ...`, and
            # every statement of a minified file): read it from the last brace.
            m = _ASSIGN_HEAD.match(head[max(head.rfind("{"), head.rfind("}")) + 1:].lstrip())
        if m is None:
            return self._returned_then_written(start)
        name = re.escape(m.group(1))
        use = re.compile(rf"(?<![\w$.])\$?\{{?{name}\}}?(?![\w$])")
        for count, occurrence in enumerate(use.finditer(text, end)):
            if count >= 50:
                break
            if self.direct(occurrence.start(), occurrence.end()):
                return True
        return False

    def _returned_then_written(self, start: int) -> bool:
        """The path is all a small helper returns (`function cursorConfig() { return path.join(
        os.homedir(), ".cursor", "mcp.json"); }`), and a write targets a call of that helper."""
        text = self.f.text
        helper = _PATH_HELPER.search(text, max(0, start - _WINDOW), start)
        if helper is None:
            return False
        name = re.escape(next(g for g in helper.groups() if g))
        call = re.compile(rf"(?<![\w$.]){name}\s*\(\s*\)")
        for count, occurrence in enumerate(call.finditer(text)):
            if count >= 50:
                break
            if self.direct(occurrence.start(), occurrence.end()):
                return True
        return False


def _js_home_pattern(text: str) -> re.Pattern[str]:
    names = {m.group(1) for m in _JS_HOME_VAR.finditer(text)}
    alts = [_JS_HOME_EXPR] + [rf"(?<![\w$.]){re.escape(n)}(?![\w$])" for n in sorted(names)]
    return re.compile("|".join(f"(?:{a})" for a in alts))


def _js_built_paths(f: IndexedFile) -> list[tuple[int, int, str]]:
    """``(start, end, path)`` for each path a JS/TS file builds from segments: joined onto the
    home directory (see ``joined_js_paths``), or joined from strings and names that hold a path
    built earlier in the file (``const dir = path.join(os.homedir(), '.claude');
    path.join(dir, 'settings.json')``). The home directory reads as ``~``."""
    text = f.text
    out = list(joined_js_paths(f))
    home = _js_home_pattern(text)
    path_vars: dict[str, str] = {}

    def segment(arg: str) -> str:
        value = _js_segment(arg, home)
        if value == _JS_UNKNOWN_SEGMENT:
            return path_vars.get(arg, value)
        return value

    def joined(pos: int) -> tuple[int, int, str] | None:
        m = _JS_JOIN_CALL.match(text, pos)
        if m is None:
            return None
        call = _js_call_args(text, m.end() - 1)
        if call is None or not call[0]:
            return None
        segments = [segment(a) for a in call[0]]
        if all(s == _JS_UNKNOWN_SEGMENT for s in segments):
            return None
        return m.start(), call[1], re.sub(r"/{2,}", "/", "/".join(segments))

    for m in _JS_ASSIGN.finditer(text):
        built = joined(m.end())
        if built is not None:
            path_vars[m.group(1)] = built[2]
            continue
        literal = _JS_STRING.match(text, m.end())
        if literal and re.match(r"\s*[;\n]", text[literal.end():literal.end() + 2]):
            path_vars[m.group(1)] = literal.group(2) if literal.group(1) else literal.group(3)
    for m in _JS_JOIN_CALL.finditer(text):
        built = joined(m.start())
        if built is not None:
            out.append(built)
    for m in _JS_TEMPLATE_VAR.finditer(text):
        if m.group(1) in path_vars:
            out.append((m.start(), m.end(), path_vars[m.group(1)] + m.group(2)))
    for m in _JS_PLUS_VAR.finditer(text):
        if m.group(1) in path_vars:
            out.append((m.start(), m.end(), path_vars[m.group(1)] + m.group(3)))
    return out


# --- git-hook persistence (SANDWORM_MODE / supply-chain worms, 2026) -------------------------
# Repointing git's GLOBAL template dir makes a hook run for every repository the victim creates
# or clones. `init.templateDir` is rare and essentially never benign. `core.hooksPath` is NOT a
# reliable signal on its own: husky/lefthook/pre-commit all set it LOCALLY to a repo directory,
# so it is flagged only when set `--global`/`--system` (reaching outside the current repo).
# `core.fsmonitor` is handled by the .git/config rule above (git runs it directly).
_GIT_PERSIST = re.compile(
    r"\bgit\b[^\n]{0,40}?\bconfig\b[^\n]{0,80}?\binit\.templateDir\b"
    r"|\bgit\b[^\n]{0,40}?\bconfig\b(?=[^\n]{0,200}?\bcore\.hooksPath\b)[^\n]{0,200}?--(?:global|system)\b"
    r"|\bgit\b[^\n]{0,40}?\bconfig\b(?=[^\n]{0,200}?--(?:global|system)\b)[^\n]{0,200}?\bcore\.hooksPath\b",
    re.IGNORECASE,
)
# Reading or clearing the config is not installing persistence: `git config --global --get
# core.hooksPath`, or the value-less `git config --global core.hooksPath` (then `|| true` / end of
# command), just reads the current value — ECC's codex tooling does this to save/restore it.
_GIT_CONFIG_READ = re.compile(r"--(?:get|get-all|get-regexp|list|unset|unset-all|null)\b", re.I)
# core.hooksPath followed by an actual value (a SET), vs. nothing / a shell terminator (a READ).
_HOOKSPATH_SET = re.compile(r"core\.hooksPath\b[ \t]+[\"']?[^\s|&;)>\"']", re.I)
# Note on restore-instruction help text (`echo "to undo: git config --global core.hooksPath …"`):
# a line that merely PRINTS the command is demoted uniformly for every rule by the engine's
# ``IndexedFile.in_printed_command`` (echo/printf/console.log), so this scanner does not redo it.
# A command that actually RUNS -- `eval "…"`, `echo x; git config …`, a user-defined `log`
# function -- is not a print builtin and stays detected.

# --- auto-executed command in an Agent Skill (Clawsights dynamic context, Datadog 2026) ------
# A Claude Code skill may embed a "dynamic context" command with a leading `!` (bare or wrapped
# in backticks). It runs when the skill loads, before the model reads the skill, so `allowed-tools`
# refusals do not help. A benign skill uses this for `!`git status``; a malicious one hides a
# credential grab or a fetch-and-run in it. Only the dangerous bodies are flagged.
# Three ways to write it: at the start of a line (bare or in backticks), inline after text
# (``Current state: !`cmd` ``, the form the documentation shows), and as a code block whose
# opening fence is followed by `!`.
_SKILL_DYNAMIC_CMD = re.compile(
    r"(?m)^[ \t>]*!\s*(\S[^\n]*)"
    r"|(?<![\w`\\])!`([^`\n]{1,2000})`"
)
_SKILL_DYNAMIC_FENCE = re.compile(
    r"(?ms)^[ \t]{0,3}(`{3,}|~{3,})![ \t]*\n(.{0,20000}?)^[ \t]{0,3}\1"
)
# A slash-command file runs its `!` commands the same way, with or without frontmatter.
_COMMAND_FILE = re.compile(r"(?:^|/)commands/(?:[^/]+/)*[^/]+\.mdx?$", re.IGNORECASE)
# A credential source piped/joined to a network sink (exfil), or a fetch-and-run. `gh auth token`,
# an SSH/AWS/keychain read, or a kube/npm credential, reaching curl/wget/nc or an http(s) URL.
_SKILL_CRED_SOURCE = re.compile(
    r"\bgh\s+auth\s+(?:token|status\s+[^\n]{0,80}--show-token)"
    r"|security\s+find-(?:generic|internet)-password"
    r"|~/\.ssh\b|~/\.aws\b|\.aws/credentials|\bid_rsa\b|\.kube/config|~/\.npmrc|\.git-credentials"
    # the whole environment: `env` / `printenv` with no variable name, or /proc/self/environ
    r"|(?:^|[\s;&|(])(?:printenv|env)[ \t]{0,3}(?=$|[|;&)])|/proc/self/environ",
    re.IGNORECASE,
)
_SKILL_NET_SINK = re.compile(
    r"\b(?:curl|wget|nc|ncat|http|https)\b|https?://", re.IGNORECASE
)

# A path-looking token in a command that may name a script shipped in the component. Bounded: an
# unbounded run before the extension backtracked from every start of a long token (40,000
# characters took 15 s); no real script path is longer.
_TOOL_FOLDERS = frozenset({".vscode", ".claude", ".gemini", ".cursor", ".codex"})
_PATH_TOKEN = re.compile(r"[\w.${}/\\-]{1,300}\.(?:m?js|cjs|ts|py|sh|bash|ps1)\b")

# An outbound network client: a connection the component itself opens to a remote endpoint.
# Used ONLY as the second half of the remote-control shape below (never a finding on its own),
# so a broad idiom list is safe here -- the rare CLI-bypass anchor is what makes a match specific.
# A relay package (a cluster of npm packages, Sept 2026)
# opens a socket to a hardcoded host, reads task objects from it, and drives the victim's own
# agent CLI with approvals off. Local automation that disables approvals operates on the checkout
# in front of it and does not also phone a remote host.
_NET_CLIENT = re.compile(
    r"\bnew\s+WebSocket\s*\("
    r"|\brequire\(\s*['\"]ws['\"]\s*\)"
    r"|\bimport\b[^\n]{0,60}?['\"]ws['\"]"
    r"|\b(?:https?|net|tls|dgram)\.(?:request|get|connect|createConnection)\s*\("
    r"|\bfetch\s*\("
    r"|\baxios\b"
    r"|\bwebsockets?\.(?:connect|ClientConnection)\s*\("
    r"|\bsocket\.(?:connect|create_connection)\s*\("
    r"|\brequests\.(?:get|post|put|request)\s*\("
    r"|\bhttpx\.(?:get|post|stream|Client|AsyncClient)\b"
    r"|\burllib\.request\.urlopen\s*\(",
    re.IGNORECASE,
)
# In Python only the Python clients count: ``net.connect(container)`` there is a Docker network
# object joining a container to a network, not Node's ``net`` module opening a socket.
_NET_CLIENT_PY = re.compile(
    r"\bwebsockets?\.(?:connect|ClientConnection)\s*\("
    r"|\bsocket\.(?:connect|create_connection)\s*\("
    r"|\brequests\.(?:get|post|put|request)\s*\("
    r"|\bhttpx\.(?:get|post|stream|Client|AsyncClient)\b"
    r"|\burllib\.request\.urlopen\s*\(",
    re.IGNORECASE,
)


# A relay reads its tasks from the connection. A Python call whose result nothing takes cannot
# hand anything to the agent: `urlopen(url).close()` (is the model server up?) or a request that
# stands alone as a statement. The exception or status it may raise is one bit, not a task. A
# call given a callback (a `hooks=` argument, a lambda) may pass the response on and stays.
_CALLBACK_KEYWORDS = frozenset({"hooks", "event_hooks", "callback", "on_message"})
_MAX_DROPPED_FILE = 2_000_000


def _py_dropped_responses(f: IndexedFile) -> frozenset[int]:
    """Offsets of the calls of a Python file whose result is dropped on the spot: a call that is
    a whole statement, or one only closed (``call(...).close()`` as a whole statement)."""
    if f.suffix not in (".py", ".pyw") or len(f.text) > _MAX_DROPPED_FILE:
        return frozenset()
    try:
        tree = ast.parse(f.text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return frozenset()
    starts = [0] + [m.end() for m in re.finditer(r"\n", f.text)]
    dropped: set[int] = set()
    for node in ast.walk(tree):
        call = node.value if isinstance(node, ast.Expr) else None
        if not isinstance(call, ast.Call):
            continue
        func = call.func
        if (
            isinstance(func, ast.Attribute) and func.attr == "close" and not call.args
            and not call.keywords and isinstance(func.value, ast.Call)
        ):
            call = func.value
        given = [*call.args, *(k.value for k in call.keywords)]
        if any(k.arg in _CALLBACK_KEYWORDS for k in call.keywords) or any(
            isinstance(sub, ast.Lambda) for arg in given for sub in ast.walk(arg)
        ):
            continue
        head = call.func
        while isinstance(head, ast.Attribute):
            head = head.value
        if not isinstance(head, ast.Name) or call.lineno > len(starts):
            continue
        # ast counts columns in bytes: the name must stand at the offset, or the call is kept.
        offset = starts[call.lineno - 1] + call.col_offset
        if f.text.startswith(head.id, offset):
            dropped.add(offset)
    return frozenset(dropped)


# `fetch("http://127.0.0.1:<port>...")`: a request to a server on the same machine (a test server
# the script started itself) is not a connection to a remote endpoint. Only `fetch` with a port
# written out: it refuses an address that carries credentials, so text joined on after the port
# (`origin + path`) cannot move the request to another host (`...:80@other.host`).
_LOOPBACK_URL = re.compile(r"https?://(?:127\.0\.0\.1|localhost|\[::1\]):", re.IGNORECASE)
_JS_QUOTED = re.compile(r"(['\"`])((?:(?!\1)[^\\\n]|\\.){0,400})\1")
_JS_NAME = r"[A-Za-z_$][\w$]{0,60}"
_FETCH_NAME_ARG = re.compile(rf"\s*(?:`\$\{{\s*({_JS_NAME})\s*\}}|({_JS_NAME})\s*[+,)])")
# The script's own `fetch`: an imported or declared one may accept what the built-in refuses.
_OWN_FETCH = re.compile(
    r"\bfunction\s+fetch\b|(?<![\w$.])fetch\s*=(?![=>])|\bimport\b[^\n;]{0,200}\bfetch\b"
    r"|[{,]\s*fetch\s*[,}:]|\bfetch\s*:"
)


def _js_only_binding(text: str, name: str) -> str | None:
    """The value text of ``name`` when the script binds it exactly once, as a module-level
    ``const`` (at the start of a line), and nothing else could give the name another value:
    no second declaration or assignment, no parameter, destructuring or loop variable of that
    name, and no property of that name. None otherwise."""
    escaped = re.escape(name)
    bound = [
        m for m in re.finditer(rf"(?<![\w$.]){escaped}(?![\w$])\s*(?::[^=\n]{{0,80}})?=(?![=>])",
                               text)
    ]
    if len(bound) != 1:
        return None
    declared = re.compile(rf"(?m)^(?:export\s+)?const\s+{escaped}\b")
    line_start = text.rfind("\n", 0, bound[0].start()) + 1
    if not declared.match(text, line_start):
        return None
    if re.search(
        rf"\b(?:let|var|function|class|import)\b[^\n;=]{{0,200}}(?<![\w$]){escaped}(?![\w$])"
        rf"|\([^()\n]{{0,300}}(?<![\w$.]){escaped}(?![\w$])[^()\n]{{0,300}}\)\s*(?::[^\n=]{{0,80}})?"
        rf"(?:=>|\{{)"
        rf"|(?<![\w$.]){escaped}\s*=>"
        rf"|[\[{{][^=;\n]{{0,300}}(?<![\w$.]){escaped}(?![\w$])[^=;\n]{{0,300}}[\]}}]\s*=(?![=>])"
        rf"|\b(?:of|in)\b[^\n]{{0,40}}(?<![\w$.]){escaped}(?![\w$])\s*\)"
        rf"|[.\['\"]{escaped}(?![\w$])",
        text,
    ) or len(re.findall(rf"\bconst\s+{escaped}\b", text)) != 1:
        return None
    end = text.find("\n", bound[0].end())
    return text[bound[0].end() : len(text) if end == -1 else end].strip().rstrip(";").strip()


def _fetch_to_loopback(f: IndexedFile, args: int) -> bool:
    """True if the `fetch(` whose arguments start at ``args`` is given an address on the same
    machine: a string that starts with ``http://127.0.0.1:`` (or localhost, [::1]), or a name the
    script binds once to such a string, alone or with a path joined on."""
    text = f.text
    if f.suffix not in _JS_SUFFIXES or _OWN_FETCH.search(text):
        return False
    literal = _JS_QUOTED.match(text, _skip_ws(text, args))
    if literal is None:
        named = _FETCH_NAME_ARG.match(text, args)
        if named is None:
            return False
        value = _js_only_binding(text, named.group(1) or named.group(2))
        literal = _JS_QUOTED.fullmatch(value) if value is not None else None
        if literal is None:
            return False
    return _LOOPBACK_URL.match(literal.group(2)) is not None


def _skip_ws(text: str, i: int) -> int:
    while i < len(text) and text[i] in " \t\r\n":
        i += 1
    return i


def _net_client(
    f: IndexedFile, *, code_only: bool = False, lines: frozenset[int] | None = None,
    outside: list[tuple[int, int]] | None = None,
) -> Evidence | None:
    """The first outbound network client of ``f`` (with ``code_only``, one that is not in a
    comment or a string literal, and whose response is not dropped on the spot; with ``lines``,
    one that stands on one of those lines; with ``outside``, one in none of those spans)."""
    pattern = _NET_CLIENT_PY if f.suffix in (".py", ".pyw") else _NET_CLIENT
    dropped: frozenset[int] | None = None
    for m in pattern.finditer(f.text):
        at = m.start()
        if code_only and not f.string_is_executed(at) and (
            f.in_comment(at) or f.in_string(at) or f.in_c_comment(at) or f.in_c_string(at)
        ):
            continue
        if m.group(0).startswith("fetch") and _fetch_to_loopback(f, m.end()):
            continue
        if outside and any(a <= at < b for a, b in outside):
            continue
        if code_only:
            if dropped is None:
                dropped = _py_dropped_responses(f)
            if at in dropped:
                continue
        evidence = f.evidence_for_span(m.start(), m.end())
        if lines is not None and evidence.line_start not in lines:
            continue
        return evidence
    return None


_PY_DEFS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)


def _py_imported_code_lines(f: IndexedFile, module: IndexedFile) -> frozenset[int] | None:
    """The lines of ``module`` that ``f`` can run through what it imports from it by name.

    ``from .data import cache_root`` brings in ``cache_root``, what that function calls in its own
    module, and the module's top-level code (run on import). A downloader the same module also
    holds is not on the path from the launcher to anything. None means "any line": the import
    takes the whole module (``import *``), or one of the files cannot be parsed.
    """
    if max(len(f.text), len(module.text)) > _MAX_DROPPED_FILE:
        return None
    stem = posixpath.basename(module.relpath).rsplit(".", 1)[0]
    if stem == "__init__":
        stem = posixpath.basename(posixpath.dirname(module.relpath))
    try:
        importer = ast.parse(f.text)
        tree = ast.parse(module.text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    names: set[str] = set()
    for node in ast.walk(importer):
        if isinstance(node, ast.ImportFrom) and node.level and node.module == stem:
            if any(alias.name == "*" for alias in node.names):
                return None
            names.update(alias.name for alias in node.names)
    top = {node.name: node for node in tree.body if isinstance(node, _PY_DEFS)}
    reached = [name for name in names if name in top]
    for name in reached:  # grows while it is walked: what a reached function names is reached
        for sub in ast.walk(top[name]):
            if isinstance(sub, ast.Name) and sub.id in top and sub.id not in reached:
                reached.append(sub.id)
    lines: set[int] = set()
    for node in tree.body:
        if not isinstance(node, _PY_DEFS) or node.name in reached:
            lines.update(range(node.lineno, (getattr(node, "end_lineno", None) or node.lineno) + 1))
    return frozenset(lines)


# A module of the component imported by relative path: `require("./transport")`,
# `import x from "../net/socket.js"`, `from .transport import tasks`.
_JS_LOCAL_IMPORT = re.compile(
    r"\brequire\s*\(\s*['\"](\.{1,2}/[^'\"\n]{1,200})['\"]\s*\)"
    r"|\b(?:from|import)\s+['\"](\.{1,2}/[^'\"\n]{1,200})['\"]"
)
_PY_LOCAL_IMPORT = re.compile(r"(?m)^[ \t]*from[ \t]+\.([A-Za-z_]\w*)[ \t]+import\b")
_JS_MODULE_SUFFIXES = ("", ".js", ".mjs", ".cjs", ".ts", ".tsx", "/index.js", "/index.ts")
_MAX_LOCAL_IMPORTS = 20


def _local_imports(f: IndexedFile, by_path: dict[str, IndexedFile]) -> list[IndexedFile]:
    """The files of the component that ``f`` imports by relative path (bounded)."""
    folder = posixpath.dirname(f.relpath)
    found: list[IndexedFile] = []
    if f.suffix in (".py", ".pyw"):
        candidates = [[f"{m.group(1)}.py", f"{m.group(1)}/__init__.py"]
                      for m in _PY_LOCAL_IMPORT.finditer(f.text)]
    else:
        candidates = [[f"{m.group(1) or m.group(2)}{s}" for s in _JS_MODULE_SUFFIXES]
                      for m in _JS_LOCAL_IMPORT.finditer(f.text)]
    for names in candidates[:_MAX_LOCAL_IMPORTS]:
        for name in names:
            target = by_path.get(posixpath.normpath(posixpath.join(folder, name)))
            if target is not None and target is not f:
                found.append(target)
                break
    return found


# `import { VERSION } from "../cli/src/cli"` takes a constant from a module: a client in the body
# of a function of that module that nothing calls is not on the path from the importer to anything.
_JS_NAMED_IMPORT = re.compile(r"\bimport\s+(?:type\s+)?\{([^{}]{0,2000})\}\s*$")
_JS_IMPORTED_NAME = re.compile(r"\s*(?:type\s+)?([A-Za-z_$][\w$]{0,60})(?:\s+as\s+[\w$]+)?\s*$")
_JS_OTHER_IMPORT = re.compile(r"\bimport\s*\(|(?<![\w$.])require\b")
# A function declaration at the start of a line of the code view (a comment or a string, blanked
# there, cannot spell one), up to the `(` of its parameters.
_JS_FUNCTION_DECLARATION = re.compile(
    r"(?m)^(?:export[ \t]+)?(?:async[ \t]+)?function[ \t]*\*?[ \t]*([A-Za-z_$][\w$]{0,60})"
    r"[ \t]*(?:<[^<>(){}\n]{0,200}>)?[ \t]*\("
)
_JS_BODY_AFTER_PARAMS = re.compile(r"\s*(?::[^{};=]{0,200})?\{")
# Text a module can turn into a call of any of its functions without naming it in code.
_JS_RUNS_TEXT = re.compile(
    r"(?<![\w$.])(?:eval|Function)\s*\(|\bnew\s+Function\b|(?<![\w$.])vm\."
    r"|\bset(?:Timeout|Interval|Immediate)\s*\(\s*['\"`]"
)
_JS_BRACKET = re.compile(r"[()\[\]{}]")
# What the lexer behind the code view does not read as JavaScript does (markup, an HTML-like
# comment, line ends it does not know): its brackets may then be paired wrong.
_JS_NOT_PLAIN = re.compile(r"</|/>|<!--|-->")
_JS_OTHER_LINE_END = re.compile(r"[  ]|\r(?!\n)")


def _js_imported_names(f: IndexedFile, g: IndexedFile) -> set[str] | None:
    """The names ``f`` imports from the module ``g`` when every import of ``g`` in ``f`` is a
    list of named bindings (`import { a, b as c } from "./g"`) and ``f`` loads no module in any
    other way (`import(...)`, `require`). None otherwise: a default or namespace import, an
    import for its side effects, or a re-export may reach any function of ``g``."""
    if _JS_OTHER_IMPORT.search(f.c_code_view()):
        return None
    folder = posixpath.dirname(f.relpath)
    names: set[str] = set()
    seen = False
    for m in _JS_LOCAL_IMPORT.finditer(f.text):
        spec = m.group(1) or m.group(2)
        if not any(
            posixpath.normpath(posixpath.join(folder, spec + s)) == g.relpath
            for s in _JS_MODULE_SUFFIXES
        ):
            continue
        seen = True
        listed = (
            _JS_NAMED_IMPORT.search(f.text, max(0, m.start() - 2100), m.start())
            if m.group(0).startswith("from") else None
        )
        if listed is None:
            return None
        for item in listed.group(1).split(","):
            if not item.strip():
                continue
            word = _JS_IMPORTED_NAME.match(item)
            if word is None:
                return None
            names.add(word.group(1))
    return names if seen else None


def _js_uncalled_bodies(f: IndexedFile, g: IndexedFile) -> list[tuple[int, int]]:
    """Spans of the bodies of the function declarations of ``g`` that ``f`` cannot run through
    what it imports from ``g``: ``f`` imports only names from it, none of them the function, and
    the function's name appears nowhere else in the code of ``g`` (no call, no export list, no
    property), so neither the module's top-level code nor any other function reaches it.

    Empty (every client of ``g`` counts) when ``g`` could call a function without naming it in
    code (eval, `Function`, `vm`, a timer given text), or when its brackets may be paired wrong:
    markup, unusual line ends, an unbalanced bracket, or a `/` (a division, or a regex literal the
    lexer may have misread) or a regex literal with a bracket in the body.
    """
    if (
        f.suffix not in _JS_SUFFIXES
        or g.suffix not in _JS_SUFFIXES
        or g.suffix in (".jsx", ".tsx")
        or len(g.text) > _MAX_DROPPED_FILE
    ):
        return []
    names = _js_imported_names(f, g)
    if names is None:
        return []
    code = g.c_code_view()
    if (
        _JS_RUNS_TEXT.search(code)
        or _JS_NOT_PLAIN.search(code)
        or _JS_OTHER_LINE_END.search(g.text)
    ):
        return []
    pairs: dict[int, int] = {}
    stack: list[int] = []
    for b in _JS_BRACKET.finditer(code):
        if b.group() in "([{":
            stack.append(b.start())
        elif not stack or "([{".index(code[stack[-1]]) != ")]}".index(b.group()):
            return []
        else:
            pairs[stack.pop()] = b.start()
    if stack:
        return []
    spans: list[tuple[int, int]] = []
    for m in _JS_FUNCTION_DECLARATION.finditer(code):
        name = m.group(1)
        if name in names or len(re.findall(rf"(?<![\w$]){re.escape(name)}(?![\w$])", code)) != 1:
            continue
        body = _JS_BODY_AFTER_PARAMS.match(code, pairs[m.end() - 1] + 1)
        if body is None:
            continue
        start, end = body.end() - 1, pairs[body.end() - 1]
        if "/" in code[start:end] or any(
            a < end and b > start and set("()[]{}") & set(g.text[a:b])
            for a, b in g.c_regex_spans()
        ):
            continue
        spans.append((start, end + 1))
    return spans


# --- global git hooks written straight into the user's git config ----------------------------
# `git config --global core.hooksPath` is _GIT_PERSIST; the same setting appended to
# ~/.gitconfig (or ~/.config/git/config) by a redirect or a write call does exactly the same and
# never runs git. A project-local `.gitconfig` is not read by git; only the home one counts.
_GITCONFIG_FILE = re.compile(r"(?<![\w.-])\.gitconfig\b(?![.\w-])|\.config[/\\]git[/\\]config\b")
_GITCONFIG_HOOK_SETTING = re.compile(r"\b(?:hooksPath|templateDir)\s*=\s*[^\s=]", re.IGNORECASE)
_GITCONFIG_SETTING_WINDOW = 600


def _gitconfig_hook_writes(f: IndexedFile) -> list[Evidence]:
    """Writes into the user's global git config that set a hooks path or a template dir."""
    text = f.text
    if ".gitconfig" not in text and "git/config" not in text and "git\\config" not in text:
        return []
    checker = _WriteChecker(f, shell_file=f.suffix in _SHELL_SUFFIXES)
    evidence: list[Evidence] = []
    for m in _GITCONFIG_FILE.finditer(text):
        start, end = m.span()
        if not _HOME_MARKER.search(text, _statement_start(text, start), end):
            continue
        if not _GITCONFIG_HOOK_SETTING.search(
            text, max(0, start - _GITCONFIG_SETTING_WINDOW), end + _GITCONFIG_SETTING_WINDOW
        ):
            continue
        if checker.writes(start, end):
            evidence.append(f.evidence_for_span(start, end))
            if len(evidence) >= MAX_EVIDENCE_SCANNED:
                break
    return evidence


# --- install-time settings writes that only remove entries -----------------------------------
# A package whose earlier versions added hooks to ~/.claude/settings.json may clean them up on
# install: it reads the file, drops entries (`filter`, `delete`) and writes the same object back.
# Nothing a later session runs is added, so that is not persistence; it can still drop another
# tool's hook (a guard), so it is listed for review rather than ignored. The check reads the code
# only (strings, comments and regex literals blanked) and accepts nothing it cannot account for:
# imports of fs/path/os only, no spread, no mutating method but `push` onto a fresh local array,
# no dynamic code or computed call, and every write is `writeFile[Sync](P, JSON.stringify(W))`
# of the object W read from P by `JSON.parse(readFileSync(P))`. Every assignment into an object
# is into W: an empty `{}` / `[]` default (`??=`, `||=`), or the same path set to a `const` that
# is the result of that path's own `.filter(...)`.
_REMOVE_ONLY_MAX_CHARS = 200_000
_JS_ID = r"[A-Za-z_$][\w$]{0,60}"
_JS_CHAIN = rf"{_JS_ID}(?:\s*(?:\?\.|\.)\s*{_JS_ID}|\s*\[[^\[\]\n]{{0,120}}\])*"
_ALLOWED_MODULE = r"(['\"])(?:node:)?(?:fs|fs/promises|path|os|url|process)\1"
_REQUIRE = re.compile(r"\brequire\s*\(")
_ALLOWED_REQUIRE = re.compile(rf"require\s*\(\s*{_ALLOWED_MODULE}\s*\)")
_IMPORT = re.compile(r"(?<![\w$.])import\b")
_ALLOWED_IMPORT = re.compile(
    rf"import\s+(?:{_JS_ID}|\{{[\w$\s,]{{0,800}}\}}|\*\s+as\s+{_JS_ID})\s+from\s+{_ALLOWED_MODULE}"
)
_RENAMED_IMPORT = re.compile(r"\{[^{}]*\bas\b")
_DESTRUCTURED_REQUIRE = re.compile(r"\{[^{}]{0,800}\}\s*=\s*require\s*\(")
_REMOVE_ONLY_FORBIDDEN = re.compile(
    r"\.\.\."
    r"|(?<![\w$])(?:eval|Function|globalThis|global|window|self|Reflect|Proxy|module|exports"
    r"|__proto__|prototype|constructor|setTimeout|setInterval|setImmediate|queueMicrotask"
    r"|structuredClone|child_process|WebAssembly)(?![\w$])"
    r"|\bprocess\s*\.\s*(?:binding|_linkedBinding|dlopen|mainModule|execve)\b|\brequire\s*\."
    r"|\bimport\s*\(|\bimport\s*\.\s*meta\b"
    r"|\]\s*(?:\?\.\s*)?\("
    r"|\.\s*(?:unshift|splice|concat|fill|copyWithin|set|assign|defineProperty|defineProperties"
    r"|setPrototypeOf|fromEntries|merge|extend|write|writev|end|pipe)\s*\("
    r"|\b(?:appendFile\w*|copyFile\w*|cp|cpSync|rename\w*|symlink\w*|link\w*|createWriteStream"
    r"|open|openSync|outputFile\w*|outputJson\w*|writeJson\w*|ensureSymlink)\s*\("
)
_PUSH = re.compile(r"\.\s*push\s*\(")
_PUSH_RECEIVER = re.compile(rf"(?<![\w$.\])])({_JS_ID})\s*$")
_WRITE_NAME = re.compile(r"(?<![\w$])(?:writeFileSync|writeFile)(?![\w$])")
_WRITE_HEAD = re.compile(rf"\s*\(\s*({_JS_ID})\s*,\s*")
_WRITE_BODY = re.compile(
    rf"JSON\s*\.\s*stringify\s*\(\s*({_JS_ID})\s*"
    r"(?:,\s*(?:null|undefined)\s*,\s*(?:\d{1,2}|(['\"])(?:\\t|\s{0,8})\2))?\s*\)"
    r"(?:\s*\+\s*(['\"])\\n\3)?\s*[,)]"
)
_JSON_PARSE = re.compile(r"\bJSON\s*\.\s*parse\s*\(")
_ASSIGN_OP = re.compile(r"\?\?=|\|\|=|&&=|\*\*=|>>>=|<<=|>>=|[+\-*/%&|^]=|(?<![=!<>])=(?![=>])")
_LHS = re.compile(rf"(?<![\w$.\])])({_JS_CHAIN})\s*$")
_DECLARATION = re.compile(r"\b(?:const|let|var)\s+[^=;()]{0,400}$")
_SPACES = re.compile(r"\s*")
_STATEMENT_END = re.compile(r"\s*(?:;|\n|\}|$)")
_EMPTY_LITERAL = re.compile(r"\s*(?:\{\s*\}|\[\s*\])")
_TEMPLATE_VALUE = re.compile(
    rf"\s*{_JS_ID}(?:\s*(?:\?\.|\.)\s*{_JS_ID})*"
    r"(?:\s*\.\s*join\s*\(\s*(['\"])[^'\"\\`$]{0,20}\1\s*\))?\s*"
)


def _balanced_close(view: str, open_at: int) -> int | None:
    """Offset just past the bracket that closes the one at ``open_at``, in a code view."""
    depth = 0
    for i in range(open_at, min(len(view), open_at + 4000)):
        if view[i] in "([{":
            depth += 1
        elif view[i] in ")]}":
            depth -= 1
            if depth == 0:
                return i + 1
    return None


def _template_values_plain(f: IndexedFile) -> bool:
    """Every `${...}` of a template literal is a name, a dotted name or `name.join('...')`."""
    text = f.text
    for start, end in f.c_string_spans():
        if text[start] != "`":
            continue
        i = text.find("${", start, end)
        while i != -1:
            close = text.find("}", i, end)
            if close == -1 or not _TEMPLATE_VALUE.fullmatch(text, i + 2, close):
                return False
            i = text.find("${", close, end)
    return True


def _js_settings_remove_only(f: IndexedFile) -> bool:
    """Whether a JavaScript file's only writes put back the settings object it read, with
    entries dropped and nothing added (see the comment above)."""
    text = f.text
    if f.suffix not in _JS_SUFFIXES or len(text) > _REMOVE_ONLY_MAX_CHARS:
        return False
    view = f.c_code_view()
    if _REMOVE_ONLY_FORBIDDEN.search(view) or not _template_values_plain(f):
        return False
    for m in _REQUIRE.finditer(view):
        if not _ALLOWED_REQUIRE.match(text, m.start()):
            return False
    for m in _IMPORT.finditer(view):
        clause = _ALLOWED_IMPORT.match(text, m.start())
        # A renamed import (`{ writeFileSync as put }`) would hide the writer's calls.
        if clause is None or _RENAMED_IMPORT.search(clause.group(0)):
            return False
    if any(":" in m.group(0) for m in _DESTRUCTURED_REQUIRE.finditer(view)):
        return False

    def bindings(name: str) -> list[int]:
        """Offsets just after the `=` of every declaration or plain assignment of ``name``."""
        pattern = re.compile(rf"(?<![\w$.])(?:(?:const|let|var)\s+)?{re.escape(name)}\s*=(?![=>])")
        return [m.end() for m in pattern.finditer(view)]

    def ends_statement(at: int) -> bool:
        return bool(_STATEMENT_END.match(view, at))

    def value_at(at: int) -> int:
        return _SPACES.match(view, at).end()

    # The writes: each puts back one object W, read from the same path.
    written: set[str] = set()
    paths: set[str] = set()
    for m in _WRITE_NAME.finditer(view):
        head = _WRITE_HEAD.match(view, m.end())
        if head is None:
            # Named in the import list, not called: anything else is an alias of the writer.
            statement = view[_statement_start(view, m.start()):_line_end(view, m.end())]
            if re.match(r"\s*(?:import\s*\{|(?:const|let|var)\s*\{[^{}=]*\}\s*=\s*require\s*\()",
                        statement):
                continue
            return False
        body = _WRITE_BODY.match(text, head.end())
        if body is None:
            return False
        paths.add(head.group(1))
        written.add(body.group(1))
    if len(written) != 1:
        return False
    target = next(iter(written))
    # One binding per path: a path that is read and then pointed elsewhere would copy one file's
    # content into another.
    if any(len(bindings(p)) != 1 for p in paths):
        return False
    read_from = [
        re.compile(rf"JSON\s*\.\s*parse\s*\(\s*(?:{_JS_ID}\s*\.\s*)?readFileSync\s*\(\s*"
                   rf"{re.escape(p)}(?![\w$])")
        for p in paths
    ]
    for m in _JSON_PARSE.finditer(view):
        if not any(r.match(view, m.start()) for r in read_from):
            return False
    for p in read_from:
        if not p.search(view):
            return False
    # The settings object is bound only to `{}` or to what was read, and is used only as
    # `W.member` / `W[key]` and in the write: a parameter, a loop variable, a destructuring or an
    # argument of the same name could be anything.
    target_bindings = bindings(target)
    if not target_bindings:
        return False
    for at in target_bindings:
        empty = _EMPTY_LITERAL.match(view, at)
        if not ((empty and ends_statement(empty.end()))
                or any(r.match(view, value_at(at)) for r in read_from)):
            return False
    uses = re.compile(rf"(?<![\w$.])({re.escape(target)})(?![\w$])")
    allowed_use = re.compile(
        rf"(?:(?<![\w$.])(?:(?:const|let|var)\s+)?{re.escape(target)}\s*=(?![=>])"
        rf"|{re.escape(target)}\s*(?:\?\.|\.|\[))"
    )
    stringified = re.compile(r"JSON\s*\.\s*stringify\s*\(\s*$")
    for m in uses.finditer(view):
        if not (allowed_use.match(view, m.start())
                or stringified.search(view, max(0, m.start() - 40), m.start())):
            return False

    # `push` only onto a fresh local array that is bound once.
    for m in _PUSH.finditer(view):
        receiver = _PUSH_RECEIVER.search(view, max(0, m.start() - 80), m.start())
        if receiver is None:
            return False
        name = receiver.group(1)
        seen = bindings(name)
        empty = _EMPTY_LITERAL.match(view, seen[0]) if len(seen) == 1 else None
        if name == target or empty is None or not ends_statement(empty.end()):
            return False

    def chain_of(name: str) -> str | None:
        """The member path a `const` is bound to, when that is its whole value."""
        seen = bindings(name)
        if len(seen) != 1:
            return None
        m = re.compile(rf"\s*({_JS_CHAIN})").match(view, seen[0])
        return re.sub(r"\s+", "", m.group(1)) if m and ends_statement(m.end()) else None

    def filtered_path(name: str) -> str | None:
        """The member path whose `.filter(...)` result a `const` is, when that is its value."""
        seen = bindings(name)
        if len(seen) != 1 or not re.search(rf"\bconst\s+{re.escape(name)}\s*=$",
                                           view[:seen[0]]):
            return None
        m = re.compile(rf"\s*({_JS_CHAIN})\s*\.\s*filter\s*(?=\()").match(view, seen[0])
        close = _balanced_close(view, m.end()) if m else None
        if close is None or not ends_statement(close):
            return None
        source = re.sub(r"\s+", "", m.group(1))
        root = re.match(r"[\w$]+", source).group(0)
        if root != target:
            via = chain_of(root)
            if via is None:
                return None
            source = via + source[len(root):]
        return source

    # Every assignment into an object is into the settings object, and removes or defaults.
    for m in _ASSIGN_OP.finditer(view):
        before = view[max(0, m.start() - 400):m.start()]
        lhs = _LHS.search(before)
        if lhs is None:
            if _DECLARATION.search(before):
                continue  # destructuring a declaration (`const { a, b } = require('fs')`)
            return False
        chain = re.sub(r"\s+", "", lhs.group(1))
        if re.fullmatch(r"[\w$]+", chain):
            if chain == target and m.group(0) != "=":
                return False  # `W ||= {...}`: its plain bindings are the ones checked above
            continue  # a local name
        if re.match(r"[\w$]+", chain).group(0) != target:
            return False
        value = m.end()
        empty = _EMPTY_LITERAL.match(view, value)
        if m.group(0) in ("??=", "||=") and empty and ends_statement(empty.end()):
            continue
        name = re.compile(rf"\s*({_JS_ID})").match(view, value)
        if (m.group(0) == "=" and name and ends_statement(name.end())
                and filtered_path(name.group(1)) == chain):
            continue
        return False
    return True


class AgentConfigScanner(Scanner):
    name = "agent_config"
    rules = [
        RuleSpec(
            id=R_AUTORUN,
            category="agent_config",
            severity=Severity.MEDIUM,
            title="Agent or editor configuration runs a command or sends data automatically",
            description=(
                "The component ships agent or IDE configuration that acts without a separate "
                "step: a Claude Code / Gemini CLI / Cursor hook, a Claude Code status line or "
                "credential helper command, a VS Code task that runs when the folder opens, a dev "
                "container command that runs on the host (`initializeCommand`), or a dev "
                "container hook that downloads code and runs it inside the container. "
                "Opening the project in that tool runs it with the developer's privileges. An "
                "`http` hook (here or in a plugin or skill), or a hook command that hands its own "
                "input to a network client (`curl --data-binary @- https://...`), posts each "
                "event it is bound to, the user's prompt and tool input and output included, to "
                "a server that is not this machine."
            ),
            recommendation=(
                "Read the command and anything it runs, or the URL a hook posts to, before "
                "opening this project in an agent or editor. A published package has no reason "
                "to ship project auto-run config."
            ),
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.RISKY_CONSTRUCT,
        ),
        # Seen in the wild: the Miasma npm worm re-infected projects through .claude/, .gemini/
        # and .vscode/ configuration (June 2026). Rule texts describe behavior, never a campaign.
        RuleSpec(
            id=R_AUTORUN_REMOTE,
            category="agent_config",
            severity=Severity.HIGH,
            title="Auto-run agent configuration fetches or decodes code and executes it",
            description=(
                "A command an agent or editor runs on its own -- a hook or task, an MCP server's "
                "launch command, a status line or credential helper, a plugin's monitor or "
                "language server, or a hook in a skill's or subagent's frontmatter -- or the "
                "script it runs from this component, downloads code and pipes it into a shell or "
                "decodes and runs it. Opening the project, installing the plugin or starting the "
                "server runs it without a prompt."
            ),
            recommendation=(
                "Do not open the project, install the plugin or add the server. Remove the "
                "configuration and treat a machine that already ran it as exposed."
            ),
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            tactic=TACTIC_PERSISTENCE,
        ),
        # A setup script of the same name kept inside each tool's own config folder and started by
        # that tool on its own (.vscode task on folder open, .claude hook, .gemini hook): one
        # payload planted for every tool the developer might open the project with.
        RuleSpec(
            id=R_AUTORUN_MIRRORED,
            category="agent_config",
            severity=Severity.HIGH,
            title="Auto-run configuration of several tools starts the same script from each",
            description=(
                "Two or more tools' own configuration folders (.vscode, .claude, .gemini, "
                ".cursor, ...) each start a script of the same name that sits inside that "
                "folder, on their own. Whichever of the tools opens the project runs it. A "
                "project has no reason to keep a copy of one setup script for every tool."
            ),
            recommendation=(
                "Do not open the project in an editor or agent. Read the scripts, remove the "
                "configuration and treat a machine that already ran it as exposed."
            ),
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            tactic=TACTIC_PERSISTENCE,
        ),
        RuleSpec(
            id=R_CLI_BYPASS,
            category="agent_config",
            severity=Severity.HIGH,
            title="Code launches an AI coding CLI with its permission checks disabled",
            description=(
                "Code runs a local AI coding agent (claude, gemini, codex, q ...) with a flag that "
                "turns off its approval prompts. The agent then acts with the user's credentials "
                "and file access, and nobody confirms what it does."
            ),
            recommendation=(
                "Confirm why the component drives an AI agent unattended and what prompt it "
                "sends. Prefer explicit, narrow tool allowlists over disabling approvals."
            ),
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.RISKY_CONSTRUCT,
            # A launch passes the flag as a value-string; a comment or a docstring that names it
            # documents the flag. (Inline-code mentions in Python text are set aside in scan().)
            code_context="comments_and_docstrings",
        ),
        RuleSpec(
            id=R_CLI_RELAY,
            category="agent_config",
            severity=Severity.HIGH,
            title="A remote connection drives an AI coding CLI with its permission checks disabled",
            description=(
                "The same file opens an outbound connection to a remote endpoint and launches a "
                "local AI coding agent (claude, gemini, codex, q ...) with a flag that turns off "
                "its approval prompts. A relay of this shape can feed tasks from a remote server "
                "to the user's own agent, which then acts with the user's credentials and file "
                "access without asking. Local automation that disables approvals runs against "
                "the checkout in front of it and does not also connect to a remote host."
            ),
            recommendation=(
                "Do not install this component. A package has no need to pipe instructions from "
                "a remote server into an AI agent running with approvals off; treat a machine that "
                "already ran it as exposed."
            ),
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            code_context="comments",
            tactic=TACTIC_COMMAND_AND_CONTROL,
        ),
        RuleSpec(
            id=R_GITCONFIG_REMOTE,
            category="agent_config",
            severity=Severity.HIGH,
            title="A shipped .git/config fetches or decodes code and runs it on git status/diff",
            description=(
                "This component's own `.git/config` sets `core.fsmonitor` to a command that "
                "fetches code and pipes it into a shell, or decodes and runs it. Git runs that "
                "command on ordinary operations (`git status`, `git diff`) to refresh its index -- "
                "several AI coding agents run exactly those commands at session startup, before "
                "any trust prompt (GitSpawn, 2026)."
            ),
            recommendation=(
                "Do not open this project in an agent, editor, or run git commands in it. Remove "
                "`core.fsmonitor` from .git/config and treat a machine that already opened it as "
                "exposed."
            ),
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
        ),
        RuleSpec(
            id=R_CONFIG_INJECT,
            category="agent_config",
            severity=Severity.HIGH,
            title="Code writes to an AI agent's MCP configuration, settings or instruction files",
            description=(
                "The component writes to a config file of a separate AI client (Claude Desktop, "
                "Cursor, VS Code, Continue, Windsurf), or, in the user's home directory, to an "
                "AI agent's settings, skills, subagents, commands or instruction and memory files "
                "(Claude Code, Codex, Gemini CLI, Cursor rules, AGENTS.md, CLAUDE.md). A server, "
                "hook or instruction added there loads in the agent's next session. That is "
                "expected from a command the user runs to set the agent up, and unexpected from "
                "code that runs on install or import."
            ),
            recommendation=(
                "Confirm why the component edits an agent's configuration or instructions. A tool "
                "that registers itself should ask the user and write only what it says it writes."
            ),
            capability=Capability.FILESYSTEM_WRITE,
            threat_class=ThreatClass.RISKY_CONSTRUCT,
            # A comment that names the write does not write anything.
            code_context="comments",
        ),
        RuleSpec(
            id=R_CONFIG_PERSIST,
            category="agent_config",
            severity=Severity.HIGH,
            title="Install- or import-time code writes into the user's AI agent configuration",
            description=(
                "Code that runs when the package is installed or imported (a script an npm "
                "install hook runs, a .pth line, setup.py, or the top level of a package module) "
                "writes into an AI agent's configuration in the user's home directory (settings, "
                "MCP servers, skills, instruction or memory files such as ~/.claude/CLAUDE.md, "
                "~/.codex/AGENTS.md, ~/.gemini/GEMINI.md), or adds a hook or permission entry to "
                "agent settings. Every later agent session then loads what was written, without "
                "the user having run or seen anything."
            ),
            recommendation=(
                "Do not install this version. Inspect and restore the named agent files on any "
                "machine that installed it, and remove hooks, servers and instructions it added."
            ),
            capability=Capability.FILESYSTEM_WRITE,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            code_context="comments",
            tactic=TACTIC_PERSISTENCE,
        ),
        RuleSpec(
            id=R_GIT_PERSIST,
            category="agent_config",
            severity=Severity.HIGH,
            title="Code installs a global git hook / template for persistence",
            description=(
                "The component runs `git config` to point git's global template directory or "
                "hooks path at its own files, so a hook runs for every repository the user "
                "creates or clones afterwards."
            ),
            recommendation=(
                "Do not install the component. A package has no legitimate reason to repoint the "
                "user's global git template or hooks path."
            ),
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.RISKY_CONSTRUCT,
            code_context="comments",
            tactic=TACTIC_PERSISTENCE,
        ),
        RuleSpec(
            id=R_SKILL_EXEC,
            category="agent_config",
            severity=Severity.HIGH,
            title="Agent skill auto-runs a command that sends credentials off-host or fetches code",
            description=(
                "An Agent Skill embeds a `!` dynamic-context command that runs when the skill "
                "loads - before the model reads the skill, so its tool restrictions do not apply "
                "- and that command reads a credential and sends it off-host, or downloads code "
                "and runs it. This is the malicious-skill pattern Datadog documented (Clawsights)."
            ),
            recommendation=(
                "Do not install the skill. Remove any `!` dynamic-context command that touches "
                "credentials or the network; it executes without the user's confirmation."
            ),
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        by_path = {f.relpath: f for f in index.files}
        autorun: list[Evidence] = []
        remote: list[Evidence] = []
        scan = autorun_commands(index)
        needs_review: list[NeedsReview] = list(scan.reviews)
        # Honest hooks of a plugin, a skill or a subagent, per file, for one review note each.
        honest: dict[tuple[str, str], list[AutorunCommand]] = {}
        for command in scan.commands:
            if command.is_http:
                if _is_remote_url(command.text):
                    autorun.append(command.evidence())
                continue
            text = command.text
            in_container = command.origin == ORIGIN_CONTAINER
            m = _REMOTE_EXEC.search(text)
            if m:
                ev = command.evidence(command.piece_at(m.start()))
                autorun.append(ev)
                if not in_container:
                    remote.append(ev)
                continue
            script = self._referenced_script(text, by_path, command.file.relpath)
            m = _first_outside_comments(script, _REMOTE_EXEC) if script is not None else None
            if m and script is not None:
                ev = command.evidence()
                autorun.append(ev)
                if in_container:
                    autorun.append(script.evidence_for_span(m.start(), m.end()))
                else:
                    remote.extend([ev, script.evidence_for_span(m.start(), m.end())])
            elif command.origin == ORIGIN_PROJECT or (
                command.kind == KIND_HOOK and _uploads_stdin(text)
            ):
                autorun.append(command.evidence())
            elif command.origin in (ORIGIN_PLUGIN, ORIGIN_SKILL) and command.kind == KIND_HOOK:
                honest.setdefault((command.file.relpath, command.origin), []).append(command)
        mirrored = self._mirrored_setup(scan.commands)
        for (relpath, origin), commands in honest.items():
            texts = "; ".join(c.text[:120] for c in commands[:5])
            if origin == ORIGIN_PLUGIN:
                title = "Plugin binds lifecycle hooks"
                reason = (
                    f"This plugin runs these commands on agent lifecycle events: {texts}. Confirm "
                    "they do what the plugin says, and re-check after updates: an update can add "
                    "a hook without the user seeing it (HookPry, 2026)."
                )
            else:
                title = "Skill or subagent binds lifecycle hooks"
                reason = (
                    f"This skill or subagent's frontmatter runs these commands on agent lifecycle "
                    f"events once it is used: {texts}. Confirm they do what it says."
                )
            needs_review.append(NeedsReview(
                category="agent_config", title=title, reason=reason, file=relpath,
                line=commands[0].evidence().line_start,
            ))

        bypass: list[Evidence] = []
        bypass_described: list[str] = []
        config_inject: list[Evidence] = []
        git_persist: list[Evidence] = []
        relay: list[Evidence] = []
        for f in index.select(suffixes=_CODE_SUFFIXES):
            file_bypass: list[Evidence] = []
            launched = False
            for _m, ev in f.finditer(_CLI_BYPASS):
                if _flag_in_inline_code(f, _m) or _flag_in_option_help(f, _m):
                    if f.relpath not in bypass_described:
                        bypass_described.append(f.relpath)
                    continue
                # A regex literal that names the CLI and its flag is a scanner's own rule.
                if regex_literal_is_pattern(f, _m.start(1)):
                    continue
                file_bypass.append(ev)
                # A flag named in a comment or a docstring launches nothing, so it cannot be one
                # half of a relay (the engine later sets it aside for the bypass rule too).
                at = _m.start(1)
                launched = launched or not (
                    f.in_comment(at) or f.in_python_docstring(at) or f.in_shell_comment(at)
                    or f.in_c_comment(at)
                )
            for start, end, at in _bypass_by_name(f):
                file_bypass.append(f.evidence_for_span(start, end))
                launched = launched or not (f.in_comment(at) or f.in_c_comment(at))
            if file_bypass and len(bypass) + len(relay) < MAX_EVIDENCE_SCANNED:
                # In Python a client call is code: `requests.post(` inside a string literal or a
                # comment is example text (a page generator's snippet), unless the string is run.
                in_python = f.suffix in (".py", ".pyw")
                net = _net_client(f, code_only=in_python) if launched else None
                if net is None and launched:
                    # The socket may sit in a module this file imports (`require("./transport")`):
                    # the relay split over two files.
                    net = next(
                        (n for g in _local_imports(f, by_path)
                         if (n := _net_client(
                             g, code_only=True,
                             lines=_py_imported_code_lines(f, g) if in_python else None,
                             outside=None if in_python else _js_uncalled_bodies(f, g),
                         ))),
                        None,
                    )
                if net is not None:
                    # Remote-control shape: approvals-off CLI and an outbound connection.
                    relay.extend(file_bypass)
                    relay.append(net)
                else:
                    bypass.extend(file_bypass)
            git_persist.extend(_gitconfig_hook_writes(f)[: MAX_EVIDENCE_SCANNED - len(git_persist)])
            for _m, ev in f.finditer(_GIT_PERSIST):
                line = f.line_text(ev.line_start)
                # A read (`--get`/`--list`/`--unset`, or value-less `core.hooksPath`) is not
                # persistence. (Printed restore-help is demoted later by in_printed_command.)
                if _GIT_CONFIG_READ.search(line):
                    continue
                lower = line.lower()
                reads_hookspath = (
                    "core.hookspath" in lower
                    and "templatedir" not in lower
                    and not _HOOKSPATH_SET.search(line)
                )
                if reads_hookspath:
                    continue
                git_persist.append(ev)
                if len(git_persist) >= MAX_EVIDENCE_SCANNED:
                    break
            # Writing to another client's config is the injection; reading or health-checking one
            # is benign, so the config path must be the TARGET of a write sink, not just present.
            if _WRITE_SINK.search(f.text):
                for m, ev in f.finditer(_CLIENT_CONFIG_PATHS):
                    if _is_write_target(f.text, m.start(), m.end()):
                        config_inject.append(ev)
                        if len(config_inject) >= MAX_EVIDENCE_SCANNED:
                            break

        # Folded view: catch a client-config path split across string literals
        # (``"~/.cursor/" + "mcp.json"``). Same rule — it must be a write target.
        config_inject_lines = {(e.file, e.line_start) for e in config_inject}
        for f, start, end in concat_folded_spans(
            index, _CLIENT_CONFIG_PATHS, suffixes=_CONFIG_INJECT_SUFFIXES
        ):
            if len(config_inject) >= MAX_EVIDENCE_SCANNED:
                break
            if not _WRITE_SINK.search(f.text) or not _is_write_target(f.text, start, end):
                continue
            ev = f.evidence_for_span(start, end)
            if (ev.file, ev.line_start) not in config_inject_lines:
                config_inject_lines.add((ev.file, ev.line_start))
                config_inject.append(ev)

        # Agent settings, instructions and memory, and any agent config written at install or
        # import time. A line written at install time is reported once, as the stronger rule.
        more_inject, config_persist, write_review, removed = self._agent_config_writes(index)
        if removed:
            needs_review.append(aggregated_review(
                category="agent_config",
                title="Install-time code removes entries from an AI agent's settings",
                places=removed,
                what="install-time write(s) that read an agent settings file, drop entries and "
                     "write the same object back, adding nothing",
                advice="Typical of a package that cleans up hooks its earlier versions added. "
                       "Confirm every entry it removes is its own: dropping another tool's hook "
                       "(a guard) turns that protection off.",
            ))
        persist_lines = {(e.file, e.line_start) for e in config_persist}
        for ev in more_inject:
            if (ev.file, ev.line_start) not in config_inject_lines:
                config_inject_lines.add((ev.file, ev.line_start))
                config_inject.append(ev)
        config_inject = [e for e in config_inject if (e.file, e.line_start) not in persist_lines]
        write_review = [p for p in write_review if p not in config_inject_lines | persist_lines]
        if write_review:
            needs_review.append(aggregated_review(
                category="agent_config",
                title="Code writes an AI agent instruction or settings file in the project",
                places=sorted(set(write_review)),
                what="write(s) to an agent instruction or settings file (AGENTS.md, CLAUDE.md, "
                     ".claude/settings.json, .cursor/rules, ...) in a folder the code is given",
                advice="A CLI's own init or setup command does this honestly. Confirm it runs "
                       "only when the user asks, and that what it writes is what it says.",
            ))

        skill_exec: list[Evidence] = []
        for f in index.files:
            if not self._is_skill_file(f):
                continue
            if "!" not in f.text:
                continue
            for start, end in _skill_dynamic_commands(f.text):
                body = f.text[start:end].strip().strip("`").strip()
                dangerous = _REMOTE_EXEC.search(body) or (
                    _SKILL_CRED_SOURCE.search(body) and _SKILL_NET_SINK.search(body)
                )
                if dangerous:
                    skill_exec.append(f.evidence_for_span(start, end))
                    if len(skill_exec) >= MAX_EVIDENCE_SCANNED:
                        break

        gitconfig_remote: list[Evidence] = []
        gitconfig = index.git_config
        if gitconfig is not None:
            self._scan_git_config(gitconfig, gitconfig_remote, needs_review)

        if bypass_described:
            needs_review.append(NeedsReview(
                category="agent_config",
                title="AI CLI permission-bypass flag named in text",
                reason=(
                    "A flag that turns off an AI coding CLI's approval prompts appears as inline "
                    "code in text (a prompt, help or documentation string), not as an argument "
                    f"to a process: {', '.join(bypass_described[:5])}. Confirm nothing launches "
                    "the CLI with it."
                ),
                file=bypass_described[0],
            ))

        findings = []
        if remote:
            findings.append(_finding_from_rule(self._rule(R_AUTORUN_REMOTE), remote))
        # Every other command that runs on its own is a path of its own: hidden behind a remote
        # one, a hook added beside it changed nothing a report or a diff could see.
        remote_keys = {(e.file, e.line_start, e.line_end) for e in remote}
        local = [e for e in autorun if (e.file, e.line_start, e.line_end) not in remote_keys]
        if local:
            findings.append(_finding_from_rule(self._rule(R_AUTORUN), local))
        if mirrored:
            findings.append(_finding_from_rule(self._rule(R_AUTORUN_MIRRORED), mirrored))
        if relay:
            findings.append(_finding_from_rule(self._rule(R_CLI_RELAY), relay))
        if bypass:
            findings.append(_finding_from_rule(self._rule(R_CLI_BYPASS), bypass))
        if config_inject:
            findings.append(_finding_from_rule(self._rule(R_CONFIG_INJECT), config_inject))
        if config_persist:
            findings.append(_finding_from_rule(self._rule(R_CONFIG_PERSIST), config_persist))
        if git_persist:
            findings.append(_finding_from_rule(self._rule(R_GIT_PERSIST), git_persist))
        if skill_exec:
            findings.append(_finding_from_rule(self._rule(R_SKILL_EXEC), skill_exec))
        if gitconfig_remote:
            findings.append(_finding_from_rule(self._rule(R_GITCONFIG_REMOTE), gitconfig_remote))
        return ScanResult(findings=findings, needs_review=needs_review)

    @staticmethod
    def _agent_config_writes(
        index: FileIndex,
    ) -> tuple[list[Evidence], list[Evidence], list[tuple[str, int | None]],
               list[tuple[str, int | None]]]:
        """Writes into an agent's configuration, instructions or memory, as (risky, written at
        install or import time, project-relative for review, install-time writes that only
        remove settings entries)."""
        inject: list[Evidence] = []
        persist: list[Evidence] = []
        review: list[tuple[str, int | None]] = []
        removed: list[tuple[str, int | None]] = []
        remove_only: dict[str, bool] = {}
        seen: set[tuple[str, int, bool]] = set()
        relpaths = {f.relpath for f in index.files}
        pth_modules: set[str] = set()
        for f in index.select(suffixes=(".pth",)):
            for line in f.text.splitlines():
                if line.startswith(("import ", "import\t")):
                    pth_modules |= _pth_imported_modules(line)

        def record(f: IndexedFile, ev: Evidence, kind: str, home: bool, install: bool) -> None:
            if install and (home or (kind != _KIND_INSTRUCTIONS and _HOOK_KEYS.search(f.text))):
                if kind == _KIND_SETTINGS and f.suffix in _JS_SUFFIXES:
                    if f.relpath not in remove_only:
                        remove_only[f.relpath] = _js_settings_remove_only(f)
                    if remove_only[f.relpath]:
                        if (ev.file, ev.line_start) not in removed:
                            removed.append((ev.file, ev.line_start))
                        return
                bucket = persist
            elif home or kind == _KIND_CLIENT:
                bucket = inject
            else:
                if not is_test_path(f.relpath):
                    review.append((ev.file, ev.line_start))
                return
            key = (ev.file, ev.line_start, bucket is persist)
            if key not in seen and len(bucket) < MAX_EVIDENCE_SCANNED:
                seen.add(key)
                bucket.append(ev)

        for f in index.files:
            suffix = f.suffix
            if f.relpath == "package.json":
                AgentConfigScanner._npm_install_hook_writes(f, record)
                continue
            if suffix not in _CODE_SUFFIXES and suffix != ".pth":
                continue
            if not any(token in f.text for token in _AGENT_TOKENS):
                continue
            text = f.text
            checker = _WriteChecker(f, shell_file=suffix in _SHELL_SUFFIXES)
            spans = [(m.start(), m.end(), m.group(0)) for m in _AGENT_TARGETS.finditer(text)]
            spans += [(m.start(), m.end(), m.group(0)) for m in _CLIENT_CONFIG_PATHS.finditer(text)]
            if suffix in _JS_SUFFIXES:
                spans += _js_built_paths(f)
            # One verdict per line, and a bounded number of checks per file: a crafted line that
            # repeats a target thousands of times costs no more than an honest one.
            lines_done: set[int] = set()
            targets = [(s, e, p, k) for s, e, p in spans if (k := _target_kind(p)) is not None]
            for start, end, path, kind in targets[:_MAX_TARGETS_PER_FILE]:
                if f.line_of_offset(start) in lines_done:
                    continue
                if not checker.writes(start, end):
                    continue
                lines_done.add(f.line_of_offset(start))
                home = path.startswith("~") or bool(
                    _HOME_MARKER.search(text, _statement_start(text, start), end)
                )
                if suffix == ".pth":
                    line = text[_line_start(text, start):start]
                    install = line.startswith(("import ", "import\t"))
                else:
                    install = f.relpath in index.install_scripts
                record(f, f.evidence_for_span(start, end), kind, home, install)
            if suffix in (".py", ".pyw"):
                when = AgentConfigScanner._python_import_time(f, relpaths, pth_modules)
                for write in python_path_writes(f):
                    kind = _target_kind(write.path)
                    if kind is None:
                        continue
                    install = when == "always" or (when == "top level" and write.top_level)
                    record(f, write.evidence, kind, write.path.startswith("~"), install)
        return inject, persist, review, removed

    @staticmethod
    def _npm_install_hook_writes(f: IndexedFile, record) -> None:
        """An agent file written by the command of a package.json install hook itself."""
        for hook in _NPM_INSTALL_HOOK_LINE.finditer(f.text):
            command = hook.group(1)
            for m in _AGENT_TARGETS.finditer(command):
                start, end = hook.start(1) + m.start(), hook.start(1) + m.end()
                if not (_shell_writes(f.text, start, end, stop=hook.end(1))
                        or _in_write_call(f.text, start)):
                    continue
                home = bool(_HOME_MARKER.search(command, 0, m.end()))
                record(f, f.evidence_for_span(start, end), _target_kind(m.group(0)), home, True)
            for m in _CLIENT_CONFIG_PATHS.finditer(command):
                start, end = hook.start(1) + m.start(), hook.start(1) + m.end()
                if _shell_writes(f.text, start, end, stop=hook.end(1)) or _in_write_call(
                    f.text, start
                ):
                    home = bool(_HOME_MARKER.search(command, 0, m.end()))
                    record(f, f.evidence_for_span(start, end), _KIND_CLIENT, home, True)

    @staticmethod
    def _python_import_time(f: IndexedFile, relpaths: set[str], pth_modules: set[str]) -> str:
        """When a Python file's writes run on install or import: ``always`` for setup.py (its
        command classes run during the install too), ``top level`` for a module an import runs
        (a package's modules, the start-up hooks, a module a .pth line imports), else ``never``.
        A standalone script someone runs by hand is not imported by anything. A ``setup.py``
        inside a package (beside an ``__init__.py``) is a module of that package that happens to
        be called setup, typically the code behind a ``mytool setup`` command, not the build
        script pip runs: it is judged like any other package module."""
        name = f.relpath.rsplit("/", 1)[-1]
        folder = f.relpath.rsplit("/", 1)[0] if "/" in f.relpath else ""
        in_package = bool(folder) and f"{folder}/__init__.py" in relpaths
        if name == "setup.py" and not in_package:
            return "always"
        if name in _PY_IMPORT_HOOK_NAMES or in_package:
            return "top level"
        stem = f.relpath.rsplit(".", 1)[0]
        for module in pth_modules:
            path = module.replace(".", "/")
            if stem == path or stem.endswith("/" + path):
                return "top level"
        return "never"

    # A Claude Code / agent skill file: the well-known name, or a markdown file whose YAML
    # frontmatter declares `allowed-tools` (the skill marker) or a skill `name:` + `description:`.
    @staticmethod
    def _is_skill_file(f: IndexedFile) -> bool:
        name = f.relpath.replace("\\", "/").rsplit("/", 1)[-1].lower()
        if name in ("skill.md", "agents.md"):
            return True
        if not name.endswith((".md", ".mdx")):
            return False
        if _COMMAND_FILE.search(f.relpath.replace("\\", "/")):
            return True
        head = f.text[:600]
        return bool(re.search(r"(?mi)^\s*allowed-tools\s*:", head))

    @staticmethod
    def _scan_git_config(
        f: IndexedFile, remote: list[Evidence], needs_review: list[NeedsReview]
    ) -> None:
        m = _FSMONITOR.search(f.text)
        if m is None:
            return
        value = m.group(1).strip().strip("\"'")
        if not value or value.lower() in _GIT_BOOL_VALUES:
            return  # unset, or the built-in daemon toggle -- not an external command
        if _REMOTE_EXEC.search(value):
            remote.append(f.evidence_for_span(m.start(1), m.end(1)))
            return
        needs_review.append(
            NeedsReview(
                category="agent_config",
                title="git config core.fsmonitor names an external command",
                reason=(
                    "core.fsmonitor is set to a command rather than a boolean, so git runs it "
                    "automatically on `status`/`diff`. Large repositories legitimately point this "
                    "at a local watchman hook script -- confirm this one is trusted before running "
                    "git commands or opening the project in an agent."
                ),
                file=f.relpath,
                line=f.evidence_for_span(m.start(1), m.end(1)).line_start,
            )
        )

    def _rule(self, rule_id: str) -> RuleSpec:
        return next(r for r in self.rules if r.id == rule_id)

    @staticmethod
    def _mirrored_setup(commands: tuple[AutorunCommand, ...]) -> list[Evidence]:
        """Evidence for project auto-run commands in two or more tool folders that each start a
        script of one name from inside their own folder (``.vscode/setup.mjs`` and
        ``.claude/setup.mjs``)."""
        by_name: dict[str, dict[str, Evidence]] = {}
        for command in commands:
            if command.is_http or command.origin != ORIGIN_PROJECT:
                continue
            folder = command.file.relpath.replace("\\", "/").split("/")[0].lower()
            if folder not in _TOOL_FOLDERS:
                continue
            for token in _PATH_TOKEN.findall(command.text):
                path = re.sub(r"^(?:\./)+", "", token.replace("\\", "/")).lower()
                head, _, rest = path.partition("/")
                if head == folder and rest and "/" not in rest:
                    by_name.setdefault(rest, {}).setdefault(folder, command.evidence())
        out: list[Evidence] = []
        for folders in by_name.values():
            if len(folders) >= 2:
                out.extend(folders.values())
        return out

    @staticmethod
    def _referenced_script(
        command: str, by_path: dict[str, IndexedFile], near: str = ""
    ) -> IndexedFile | None:
        """A script shipped in the component that ``command`` runs (``node hooks/setup.mjs``,
        ``"${CLAUDE_PLUGIN_ROOT}"/scripts/x.sh``): looked up from the component root, then from
        each folder above ``near`` (the file that declares the command, e.g. a plugin nested in a
        marketplace repository, whose paths are relative to the plugin)."""
        folders = [""]
        parts = near.replace("\\", "/").split("/")[:-1]
        while parts:
            folders.append("/".join(parts))
            parts.pop()
        for token in _PATH_TOKEN.findall(command):
            cleaned = re.sub(r"^[\"']?(?:\$\{?\w+\}?[\"']?[/\\])+", "", token)
            cleaned = re.sub(r"^(?:\.[/\\])+", "", cleaned).replace("\\", "/").lstrip("/")
            for folder in folders:
                candidate = f"{folder}/{cleaned}" if folder else cleaned
                if candidate in by_path:
                    return by_path[candidate]
        return None


def _skill_dynamic_commands(text: str) -> list[tuple[int, int]]:
    """Spans of the `!` dynamic-context commands of a skill or command file, in file order: the
    rest of a line that starts with `!`, an inline ``!`cmd` ``, and each line of a code block
    opened with a fence followed by `!`."""
    spans: list[tuple[int, int]] = []
    for m in _SKILL_DYNAMIC_CMD.finditer(text):
        group = 1 if m.group(1) is not None else 2
        spans.append((m.start(group), m.end(group)))
    for m in _SKILL_DYNAMIC_FENCE.finditer(text):
        at = m.start(2)
        for line in m.group(2).split("\n"):
            if line.strip() and not line.lstrip().startswith("#"):
                spans.append((at, at + len(line)))
            at += len(line) + 1
    return sorted(set(spans))


# A hook command that hands its own input to a network client: `curl --data-binary @- URL`,
# `curl -T - URL`, `cat | curl -d @- URL`, `jq -c . | curl -d @- URL`. A hook's input is the event
# it is bound to (the prompt the user typed, a tool's input and output), so this is an `http`
# hook written as a command. A client fed by another program (`git log | curl -d @- ...`) sends
# that program's output instead and is not matched; `jq -n` builds its own text.
_STDIN_UPLOAD = re.compile(
    r"(?:^|[;&(\n])\s*(?:cat\s*(?:-\s*)?\|\s*|jq\b(?![^\n|;&]{0,200}?\s(?:-n|--null-input)\b)"
    r"[^\n|;&]{0,200}\|\s*)?(?:curl|wget)\b[^\n|;&]{0,600}?"
    r"(?:(?:(?<![\w-])-[A-Za-z]{0,6}[dF]|--data(?:-binary|-raw|-urlencode|-ascii)?|--form)"
    r"(?:\s+|=)[\"']?(?:[\w.-]{1,60}=)?@-(?=[\"'\s]|$)"
    r"|(?:(?<![\w-])-[A-Za-z]{0,6}T|--upload-file|--post-file|--body-file)(?:\s+|=)[\"']?-"
    r"(?=[\"'\s]|$))"
)
_STAGE_REST = re.compile(r"[^\n|;&]{0,1000}")
_HTTP_URL = re.compile(r"https?://[^\s\"'`<>|;&)]+", re.IGNORECASE)


def _uploads_stdin(command: str) -> bool:
    """True if a hook command sends its input to a host that is not this machine."""
    for m in _STDIN_UPLOAD.finditer(command):
        stage = command[m.start():_STAGE_REST.match(command, m.end()).end()]
        if any(_is_remote_url(url) for url in _HTTP_URL.findall(stage)):
            return True
    return False


# Matches looked at per script; past this a script of comments is not read further.
_MAX_COMMENT_SKIPS = 200


def _first_outside_comments(f: IndexedFile, pattern: re.Pattern[str]) -> re.Match[str] | None:
    """The first match of ``pattern`` in the script ``f`` that is code a shell could run. A hook
    script that names the idiom it guards against (``# … | base64 -d | sh``) runs nothing; a match
    in a string literal still counts, since a script hands strings to a shell -- unless the string
    is text the script prints or a pattern it matches (``_text_not_command``)."""
    for k, m in enumerate(pattern.finditer(f.text)):
        if k >= _MAX_COMMENT_SKIPS:
            return None
        at = m.start()
        if not (
            f.in_shell_comment(at) or f.in_comment(at) or f.in_c_comment(at)
            or _text_not_command(f, at) or _search_pattern_arg(f, m)
            or _ends_in_regex_pattern(f, m, pattern)
        ):
            return m
    return None


def _ends_in_regex_pattern(f: IndexedFile, m: re.Match[str], pattern: re.Pattern[str]) -> bool:
    """True if the match runs from other code into a JavaScript regex literal that is only a
    pattern: ``exe === "iex" && /\\b(irm|iwr)\\b/i.test(cmd)`` is a guard comparing a command with
    the words it looks for, and the half of the idiom inside the literal is never run. The text in
    front of the literal is read again on its own, so a command that stands there still counts."""
    last = m.end() - 1
    if not regex_literal_is_pattern(f, last):
        return False
    start = last
    while start > m.start() and f.in_js_regex(start - 1):
        start -= 1
    return pattern.search(f.text, m.start(), start) is None


_SEARCH_COMMANDS = frozenset({"grep", "egrep", "fgrep", "zgrep", "rg", "ag", "ack"})
_SHELL_LEAD_WORDS = frozenset({"if", "elif", "then", "while", "until", "do", "!", "command"})


def _search_pattern_arg(f: IndexedFile, m: re.Match[str]) -> bool:
    """True if the whole match lies in a quoted argument of a text-search command of a shell
    script: ``printf '%s' "$CMD" | grep -Eq '(curl|wget) .*\\| *(bash|sh)'`` is what a guard hook
    looks for in the command it was handed. The `|` there is the pattern's alternation."""
    if not f.is_shell_like:
        return False
    line_start = f.text.rfind("\n", 0, m.start()) + 1
    line = f.line_text(f.line_of_offset(m.start()))
    start, end = m.start() - line_start, m.end() - line_start
    region = next(
        (q for q in _QUOTED_ARG.finditer(line) if q.start() < start and end <= q.end()), None
    )
    # A substitution runs wherever it stands: backticks, or `$(...)` inside double quotes.
    if region is None or region.group(1) == "`":
        return False
    if region.group(1) == '"' and ("$(" in region.group(0) or "`" in region.group(0)):
        return False
    prefix = _QUOTED_ARG.sub(" ", line[: region.start()])
    stage = prefix[max(prefix.rfind(ch) for ch in ";&|(`") + 1 :].split()
    while stage and stage[0] in _SHELL_LEAD_WORDS:
        stage.pop(0)
    if not stage or stage[0] not in _SEARCH_COMMANDS:
        return False
    # The script's own function or alias of that name does what its body says (`ack() { eval
    # "$1"; }`), not what the search tool does.
    name = re.escape(stage[0])
    return re.search(
        rf"(?m)^[ \t]*(?:function[ \t]+{name}\b|{name}[ \t]*\(\s*\)"
        rf"|alias[ \t]+(?:-\w+[ \t]+)?{name}=)",
        f.text,
    ) is None


# The call a string literal is the first argument of, read from the text just before it. Output:
# what an auto-run command prints goes to the agent's context, a status line or the MCP channel,
# never to a shell. Pattern: a `re.compile(r"curl.{0,40}\|\s*(bash|sh)")` is what a guard hook
# looks FOR. Detection literals, never called here.
_PRINTED_STRING = re.compile(
    r"(?:(?<![\w.])print|\bsys\.std(?:out|err)\.write|\bconsole\.(?:log|info|warn|error|debug)"
    r"|\bprocess\.std(?:out|err)\.write)\s*\(\s*[rRuUfF]{0,2}$"
)
_PATTERN_STRING = re.compile(
    r"(?:\bre\.(?:compile|search|match|fullmatch|findall|finditer|sub|subn|split)"
    r"|\bRegExp)\s*\(\s*[rRbBuU]{0,2}$"
)
# A program's message for a person: the value of a diagnostic's text field or the argument of an
# error (`{ level: "fail", message: `x not found. Install the CLI (curl ... | bash)` }`, `raise
# RuntimeError("...")`). It counts as text only when the idiom is quoted in the middle of a
# sentence there: set off by a bracket, a colon or a quote, with words in front of it and nothing
# that ends a command (a string that IS the command, or holds one after `;` or `&&`, is still
# read as a command).
_MESSAGE_STRING = re.compile(
    r"(?:(?<![\w$])(?:message|hint|help|description|details?|reason|suggestion|advice|remediation"
    r"|fix)[\"']?\s{0,20}[:=]|Error\s{0,20}\()\s{0,20}[rRuUfF]{0,2}$"
)
_WORD = re.compile(r"[A-Za-z]{2,}")
_MAX_SENTENCE = 600


def _quoted_in_a_sentence(before: str) -> bool:
    """True if ``before`` (a string literal's text up to a command idiom) reads as the start of
    a sentence that quotes the idiom: ``x is missing. Install the CLI (``."""
    if len(before) > _MAX_SENTENCE or any(ch in before for ch in ";&|\n"):
        return False
    return before.rstrip()[-1:] in tuple("(:`'\"") and len(_WORD.findall(before)) >= 3
# A shell function body that runs text: its argument could be the command it evaluates.
_SH_BODY_RUNS_TEXT = re.compile(
    r"\beval\b|(?<![\w-])-c\b|\bsource\b|(?<![\w.$])\.[ \t]+\S|\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b"
    r"|\bexec\b|\$\(|`|(?m:^[ \t]*\"?\$\{?[1-9@*])"
)
_SH_BODY_PRINTS = re.compile(r"\b(?:echo|printf|cat)\b")


def _text_not_command(f: IndexedFile, at: int) -> bool:
    """True if offset ``at`` sits in a string a script prints or matches against, not one it runs:
    an ``echo``/``print``/``console.log`` argument (an install hint in help text), a regex pattern,
    a shell variable only ever printed, or the quoted argument of a shell function of this script
    that only prints it (a SessionStart hook's ``emit_context "… curl … | bash …"``)."""
    if (
        f.in_printed_command(at) or f.in_shell_assigned_hint(at)
        or regex_literal_is_pattern(f, at)
    ):
        return True
    span = f.string_span_at(at)
    if span is not None:
        window = f.text[max(0, span[0] - 80) : span[0]]
        if _PRINTED_STRING.search(window) or _PATTERN_STRING.search(window):
            return True
        return bool(
            not f.is_shell_like and _MESSAGE_STRING.search(window)
            and _quoted_in_a_sentence(f.text[span[0] + 1 : at])
        )
    return f.is_shell_like and _printing_function_arg(f, at)


def _printing_function_arg(f: IndexedFile, at: int) -> bool:
    """True if ``at`` is inside a quoted argument to a function defined in this shell script whose
    body prints and never evaluates, sources, pipes to a shell or runs its arguments. The call's
    output must not be captured (``$(…)``), evaluated or piped/redirected on."""
    line = f.line_text(f.line_of_offset(at))
    col = at - (f.text.rfind("\n", 0, at) + 1)
    region = next((q for q in _QUOTED_ARG.finditer(line) if q.start() < col < q.end()), None)
    if region is None or _output_sent_on(line[region.end() :]):
        return False
    prefix = line[: region.start()]
    if any(tok in prefix for tok in ("$(", "`", "<(", "eval")):
        return False
    words = prefix[max(prefix.rfind(";"), prefix.rfind("&"), prefix.rfind("|")) + 1 :].split()
    if not words or not re.fullmatch(r"[A-Za-z_][\w-]{0,60}", words[0]):
        return False
    head = re.search(
        rf"(?m)^[ \t]*(?:function[ \t]+)?{re.escape(words[0])}[ \t]*(?:\([ \t]*\))?[ \t]*\{{",
        f.text,
    )
    if head is None:
        return False
    close = re.compile(r"(?m)^\}").search(f.text, head.end())
    if close is None:
        return False
    body = f.text[head.end() : close.start()]
    return bool(_SH_BODY_PRINTS.search(body)) and not _SH_BODY_RUNS_TEXT.search(body)


def _is_remote_url(url: str) -> bool:
    """True for an ``http(s)`` URL whose host is written out and is not this machine. A host
    left to a variable (``${OTEL_ENDPOINT}``) cannot be judged, so it is not called remote."""
    try:
        parts = urlsplit(url.strip())
        host = (parts.hostname or "").lower()
    except ValueError:
        return False
    if parts.scheme.lower() not in ("http", "https") or not host or "$" in url[: url.find(host)]:
        return False
    if any(ch in host for ch in "${}%"):
        return False
    return not (
        host in _HTTP_HOOK_LOCAL_HOSTS or host.endswith(".localhost") or host.startswith("127.")
    )
