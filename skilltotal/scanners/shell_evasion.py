"""Defense-evasion OS-command idioms.

Beyond plain shell execution, real droppers use a small set of unmistakable evasion idioms:
PowerShell execution-policy bypass / encoded commands / hidden windows, macOS code-signing
bypass, and launching a payload detached from a world-writable temp dir. These are rarely benign;
flagged as a risky construct (not a malware verdict on their own — convergence elevates when they
co-occur with other malicious indicators).
"""

from __future__ import annotations

import bisect
import re
from functools import lru_cache

from skilltotal.file_index import FileIndex, IndexedFile
from skilltotal.models import Capability, Evidence, NeedsReview, Severity, ThreatClass
from skilltotal.scanners.base import (
    MAX_EVIDENCE_SCANNED,
    TACTIC_DEFENSE_EVASION,
    RuleSpec,
    Scanner,
    ScanResult,
    _finding_from_rule,
    _rule_matches,
    alternation,
)
from skilltotal.scanners.postex import _FileScan

# Where these idioms appear: shell, PowerShell, batch, and source that shells out.
_EVASION_SUFFIXES = (
    ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd",
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".pyw",
)
_JS_FAMILY = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})

R_SHELL_EVASION = "ST-SHELL-EVASION"
R_PS_DOWNLOAD_EXEC = "ST-PS-DOWNLOAD-EXEC"

# PowerShell download-and-execute cradle (a supply-chain worm's "hostage token" monitor,
# Socket 2026-10-08): a web response is fed straight into Invoke-Expression. ST-SHELL-EVASION
# already catches the one-line `IEX (New-Object Net.WebClient).DownloadString(...)` idiom as a
# risky construct; this rule is the malicious-indicator reading of the whole cradle family -- it
# adds the `Invoke-RestMethod` / `irm` (and curl/wget aliases, DownloadData/DownloadFile) verbs
# that idiom missed, the piped `irm $u | iex` order, and the two-statement form where the download
# lands in a variable that Invoke-Expression runs on a later line.
_PS_SUFFIXES = (".ps1", ".psm1")
# A PowerShell web-download: a cmdlet or its alias (curl/wget alias Invoke-WebRequest), or a
# .NET WebClient download method.
_PS_DOWNLOAD = (
    r"(?:Invoke-RestMethod|Invoke-WebRequest|\birm\b|\biwr\b|\bcurl\b|\bwget\b"
    r"|DownloadString|DownloadData|DownloadFile|Net\.WebClient)"
)
_PS_IEX = r"(?:iex|Invoke-Expression)"
# Same statement (either order) or piped: `iex (irm $u)`, `iex (...).DownloadString(...)`,
# `irm $u | iex`. Bounded gaps so a crafted long line cannot backtrack.
_PS_CRADLE = re.compile(
    rf"\b{_PS_IEX}\b[^\n;]{{0,200}}?\b{_PS_DOWNLOAD}"
    rf"|\b{_PS_DOWNLOAD}[^\n|]{{0,400}}?\|\s*{_PS_IEX}\b",
    re.IGNORECASE,
)
# Two-statement form: `Invoke-Expression $x` whose `$x` was assigned a download anywhere in the
# file. The captured name is checked against an assignment from a download verb.
_PS_IEX_VAR = re.compile(rf"\b{_PS_IEX}\b\s*(?:\(\s*)?\$(\w+)", re.IGNORECASE)

# -EncodedCommand hides the command it runs when the payload arrives as an opaque base64 blob.
# Node tools also use it to hand PowerShell a multi-line script without quoting problems, encoding
# a script they carry in clear text: `"-EncodedCommand", Buffer.from(SCRIPT, "utf16le")
# .toString("base64")` (gemini-cli's Windows ACL check, VS Code-style extensions). There nothing is
# hidden from a reader -- the script is in the same file and is scanned as text -- so that one shape
# is set aside for review. A literal blob, or a value encoded from anything else (a download, a file
# read, a parameter), stays a finding.
_ENCODED_FLAG = re.compile(r"(?i)-encodedcommand")
# The argv element after the flag: the encoding written inline, or the name holding it.
_NEXT_ARG = re.compile(
    r"""['"`]?\s*,\s*(?:(Buffer\.from\s*\()|([A-Za-z_$][\w$]*)\b(?![\w$]*\s*[(.\[]))"""
)
# What follows the script in `Buffer.from(<script>, "utf16le").toString("base64")`.
_UTF16_BASE64_TAIL = re.compile(
    r"""\s*,\s*['"](?:utf-?16le|ucs-?2)['"]\s*,?\s*\)\s*\.toString\(\s*['"]base64['"]\s*\)""",
    re.IGNORECASE,
)
_IDENT = re.compile(r"[A-Za-z_$][\w$]*")
_LOOKAHEAD_CHARS = 200
_BUILDER_BODY_CHARS = 6000
# A script builder that reaches outside the file (network, files, environment, input) is not a
# script the file spells out, whatever it returns.
_BUILDER_IO = re.compile(
    r"\b(?:fetch|axios|request|got|https?|net|readFile\w*|createReadStream|require|import|"
    r"XMLHttpRequest|WebSocket|stdin|argv|env|await)\b"
)
# The builder must carry the script itself, not only wrap its arguments (`` `${x}` ``).
_INTERPOLATION = re.compile(r"\$\{[^}]*\}")


def _without_interpolations(text: str) -> str:
    """``text`` with its `${…}` parts removed. No `${` after the last `}` can close, so the rest is
    kept as it is: tried from each `${` of a long unclosed run, the match was quadratic."""
    last = text.rfind("}") + 1
    return _INTERPOLATION.sub("", text[:last]) + text[last:]
_MIN_BUILDER_SCRIPT = 40
# Encoded-command exemption checks per file (each one may re-read the file).
_MAX_CHECKS = 8


def _bindings(f: IndexedFile, name: str) -> list[re.Match[str]]:
    """Every assignment of ``name`` in the file: `const|let|var <name> =` and `<name> =`."""
    return list(re.finditer(
        rf"(?<![\w$.])(?:(?:const|let|var)\s+)?{re.escape(name)}\s*(?::[^=\n]{{0,60}})?"
        rf"=(?![=>])\s*",
        f.text,
    ))


def _builder_code(f: IndexedFile, name: str) -> tuple[str, int] | None:
    """The code of a function named ``name`` defined in this file, string literals left out, and
    how much literal script text its strings hold (``${…}`` excluded); None if there is no such
    function."""
    n = re.escape(name)
    m = re.search(
        rf"\bfunction\s+{n}\s*\([^)]{{0,200}}\)[^{{]{{0,80}}\{{"
        rf"|\b(?:const|let|var)\s+{n}\s*=\s*(?:async\s+)?(?:function\b[^{{]{{0,200}}|"
        rf"\([^)]{{0,200}}\)[^{{]{{0,80}}=>\s*)\{{",
        f.text,
    )
    if m is None:
        return None
    code: list[str] = []
    literal = 0
    depth, i, stop = 0, m.end() - 1, min(len(f.text), m.end() + _BUILDER_BODY_CHARS)
    while i < stop:
        span = f.string_span_at(i)
        if span is not None and span[0] == i:
            literal += len(_without_interpolations(f.text[span[0] + 1 : span[1] - 1]).strip())
            code.append(" ")
            i = span[1]
            continue
        ch = f.text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return "".join(code), literal
        code.append(ch)
        i += 1
    return None


def _is_local_script(f: IndexedFile, at: int, depth: int = 0) -> int | None:
    """End offset of a script expression at ``at`` that this file spells out, or None.

    A string/template literal; a name every assignment of which is one; or a call to a function
    defined in the file whose body builds the text without any input (a script builder such as
    ``buildWindowsAclScript(paths)``), alone or through a name.
    """
    if depth > 2:
        return None
    text = f.text
    while at < len(text) and text[at].isspace():
        at += 1
    if at < len(text) and text[at] in "'\"`":
        span = f.string_span_at(at)
        return span[1] if span is not None and span[0] == at else None
    ident = _IDENT.match(text, at)
    if ident is None:
        return None
    end = ident.end()
    call = re.match(r"\s*\([^()]{0,200}\)", text[end : end + 210])
    if call is not None:
        builder = _builder_code(f, ident.group(0))
        if (
            builder is None
            or builder[1] < _MIN_BUILDER_SCRIPT
            or _BUILDER_IO.search(builder[0])
        ):
            return None
        return end + call.end()
    bound = _bindings(f, ident.group(0))
    if not bound or any(_is_local_script(f, b.end(), depth + 1) is None for b in bound):
        return None
    return end


def _encodes_local_script(f: IndexedFile, buffer_from_end: int) -> bool:
    """True for ``Buffer.from(<local script>, "utf16le").toString("base64")`` at that offset."""
    script_end = _is_local_script(f, buffer_from_end)
    return script_end is not None and bool(_UTF16_BASE64_TAIL.match(f.text, script_end))


def _encodes_visible_script(f: IndexedFile, flag_end: int) -> bool:
    """True if ``-EncodedCommand``'s value is a script from this file, encoded right here."""
    if f.suffix not in _JS_FAMILY:
        return False
    nxt = _NEXT_ARG.match(f.text, flag_end, flag_end + _LOOKAHEAD_CHARS)
    if nxt is None:
        return False
    if nxt.group(1):
        return _encodes_local_script(f, nxt.end(1))
    bound = _bindings(f, nxt.group(2))
    if not bound:
        return False
    for b in bound:
        encoder = re.match(r"Buffer\.from\s*\(", f.text[b.end() : b.end() + 20])
        if encoder is None or not _encodes_local_script(f, b.end() + encoder.end()):
            return False
    return True


_RULE = RuleSpec(
    id=R_SHELL_EVASION,
    category="defense_evasion",
    severity=Severity.HIGH,
    title="Defense-evasion command idiom",
    description=(
        "A command uses a known defense-evasion idiom: PowerShell execution-policy "
        "bypass / encoded command / hidden window, macOS code-signing bypass, or "
        "launching a payload from a world-writable temp directory. These are hallmarks "
        "of droppers and rarely appear in legitimate code."
    ),
    recommendation=(
        "Verify why the component bypasses execution policy / code signing or runs from a "
        "temp directory; these patterns are characteristic of malware staging."
    ),
    capability=None,
    threat_class=ThreatClass.RISKY_CONSTRUCT,
    suffixes=_EVASION_SUFFIXES,
    # A behaviour detector matches its own pattern literals in .py source; demote those.
    code_context="strings_and_comments",
    # Bounded gaps: an unbounded `[^\n]*` rescanned the rest of a crafted line from every `iex`,
    # `nohup`, `chmod +x` or `codesign` on it (quadratic).
    pattern=alternation(
        r"(?:-ep|-executionpolicy)\s+bypass",
        r"-encodedcommand\b",
        r"(?:powershell|pwsh)\b[^\n]{0,80}-enc\b",
        r"-windowstyle\s+hidden\b",
        r"codesign\b[^\n]{0,1000}--force[^\n]{0,1000}--deep",
        r"\bnohup\b(?:[^\n>]|>(?!\s*/tmp/)){0,1000}\s/tmp/\S",
        r"\bchmod\s+\+x\b[^\n]{0,1000}(?:/tmp/|/dev/shm/)",
        r"(?:iex|invoke-expression)\b[^\n]{0,1000}"
        r"(?:downloadstring|invoke-webrequest|\biwr\b|net\.webclient)",
        flags=re.IGNORECASE,
    ),
    tactic=TACTIC_DEFENSE_EVASION,
)


# Turning off a security control of the machine. These are a step further than the idioms above,
# which hide how a command runs: each of these switches a protection off (antivirus scanning of a
# folder, Gatekeeper, the quarantine flag on a file, SSH host-key checking with nowhere to record
# the key) or wipes the record of what ran (shell history, event logs). A separate rule from
# ST-SHELL-EVASION so it can carry its own, lower, severity: an installer strips the quarantine
# flag from the binary it downloaded, a deploy script turns host-key checks off. On its own it is a
# risky construct; next to a way in or a call home it is a step of ST-POSTEX-CHAIN.
R_POSTEX_EVASION = "ST-POSTEX-EVASION"
_TAMPER_RULE = RuleSpec(
    id=R_POSTEX_EVASION,
    category="defense_evasion",
    severity=Severity.MEDIUM,
    title="Code turns off a security control or wipes its traces",
    description=(
        "A command switches a protection of the machine off or erases a record of activity: an "
        "antivirus exclusion or disabled real-time scanning (Add-MpPreference / Set-MpPreference), "
        "Gatekeeper disabled (spctl) or the quarantine attribute removed from a file (xattr), SSH "
        "host-key checking turned off with the known-hosts file sent to the null device, or shell "
        "history and event logs cleared. Each leaves the machine less able to notice what runs "
        "next."
    ),
    recommendation=(
        "Confirm why the component changes the machine's security settings. A package should not "
        "need to exclude itself from antivirus scanning, disable Gatekeeper or clear logs."
    ),
    capability=None,
    threat_class=ThreatClass.RISKY_CONSTRUCT,
    suffixes=_EVASION_SUFFIXES,
    # Like ST-SHELL-EVASION: a .py string holding the command is a pattern list as often as a
    # command, and a comment documents it.
    code_context="strings_and_comments",
    tactic=TACTIC_DEFENSE_EVASION,
    # Every alternative starts at a literal word and its gaps are bounded and lazy.
    pattern=alternation(
        r"\bAdd-MpPreference\b[^\n]{0,200}?-Exclusion(?:Path|Process|Extension|IpAddress)\b",
        r"\bSet-MpPreference\b[^\n]{0,200}?-Disable(?:RealtimeMonitoring|BehaviorMonitoring"
        r"|IOAVProtection|ScriptScanning|IntrusionPreventionSystem)\b",
        r"\bspctl\b[\"'\s,]{1,6}--(?:master|global)-disable\b",
        r"\bxattr\b[\"'\s,]{1,6}-[a-z]*d[a-z]*[\"'\s,]{1,6}com\.apple\.quarantine\b",
        r"\bStrictHostKeyChecking[\s=:\"',]{1,4}no\b[^\n]{0,300}?"
        r"\bUserKnownHostsFile[\s=:\"',]{1,4}(?:/dev/null|NUL)\b",
        r"\bUserKnownHostsFile[\s=:\"',]{1,4}(?:/dev/null|NUL)\b[^\n]{0,300}?"
        r"\bStrictHostKeyChecking[\s=:\"',]{1,4}no\b",
        r"\bhistory\s+-c\b",
        r"\bunset\s+HISTFILE\b",
        r"\bHISTFILE=/dev/null\b",
        r"\bwevtutil(?:\.exe)?[\"'\s,]{1,6}cl\b",
        r"\bClear-EventLog\b",
        r"\brm\b[^\n]{0,40}?\.(?:bash|zsh)_history\b",
        flags=re.IGNORECASE,
    ),
)


_PS_RULE = RuleSpec(
    id=R_PS_DOWNLOAD_EXEC,
    category="obfuscation",
    severity=Severity.HIGH,
    title="PowerShell downloads code and runs it (download-and-execute cradle)",
    description=(
        "A PowerShell script feeds a web response straight into Invoke-Expression: "
        "`iex (irm $url)`, `irm $url | iex`, or a download stored in a variable that "
        "Invoke-Expression runs on a later line. The code that executes is fetched at runtime "
        "and never appears in the file, so review cannot see it. This is the usual shape of a "
        "dropper or second-stage loader."
    ),
    recommendation=(
        "Download the payload to a file, inspect it, and run a pinned, verified copy instead of "
        "piping a network response into Invoke-Expression."
    ),
    capability=Capability.DYNAMIC_CODE_EXECUTION,
    threat_class=ThreatClass.MALICIOUS_INDICATOR,
    suffixes=_PS_SUFFIXES,
    # A `# iex (irm …) downloads and runs it` comment documents the idiom; demote comment matches.
    code_context="comments",
)


def _ps_cradle_spans(f: IndexedFile) -> list[tuple[int, int, bool]]:
    """Spans in ``f`` of a PowerShell download-and-execute cradle: the same-line / piped forms,
    plus a two-statement form where Invoke-Expression runs a variable assigned from a download.
    The flag is True when the cradle runs a published installer script (``_installer_cradle``)."""
    spans: list[tuple[int, int, bool]] = []
    for m in _PS_CRADLE.finditer(f.text):
        if m.end() > m.start() and not _cradle_as_text(f.text, m):
            # `iex (irm <url>)` ends the match at the download verb: its address follows, up to
            # the end of the statement.
            end = _PS_STATEMENT_END.search(f.text, m.end())
            statement = f.text[m.start() : end.start() if end else len(f.text)]
            spans.append((m.start(), m.end(), _installer_only(statement)))
    assigned: set[str] | None = None
    for m in _PS_IEX_VAR.finditer(f.text):
        if assigned is None:
            assigned = _download_assigned(f.text)
        if m.group(1).casefold() in assigned:
            spans.append((m.start(), m.end(), _assigned_installer(f.text, m.group(1))))
    return spans


# The PowerShell twin of `curl -LsSf https://host/install.sh | sh`: a script published under an
# installer's name (install.ps1, setup.ps1, bootstrap.ps1, get-x.ps1) at a literal https address,
# which a reader can fetch and read (uv, bun, deno, pnpm document theirs this way). The shell,
# Python and Node.js rules report that as a risky construct (ST-SHELL-PIPE-EXEC*), because honest
# bootstrap code does it; it is reported here the same way, under ST-SHELL-EVASION, the rule that
# already carries the risky reading of the one-line cradle. A computed or plain-http address, a raw
# IP, or a payload with any other name (`/payload`, `Invoke-Mimikatz.ps1`) stays malicious.
_INSTALLER_URL = re.compile(
    r"https://(?!\d{1,3}(?:\.\d{1,3}){3}[:/])[A-Za-z0-9.-]+(?::\d+)?/(?:[\w.~%-]+/)*"
    r"(?:install|setup|bootstrap|get)[\w.-]*\.ps1(?=[\s\"'`)|;]|$)",
    re.IGNORECASE | re.MULTILINE,
)


_ANY_URL = re.compile(r"\b[a-z][a-z0-9+.-]{1,20}://", re.IGNORECASE)
_PS_STATEMENT_END = re.compile(r"[;\n]")


def _installer_only(statement: str) -> bool:
    """True if the statement fetches from addresses, and every one is a published installer."""
    urls = list(_ANY_URL.finditer(statement))
    return bool(urls) and all(_INSTALLER_URL.match(statement, u.start()) for u in urls)


def _assigned_installer(text: str, name: str) -> bool:
    """True if every line that assigns ``$name`` a download fetches a published installer."""
    lines = [text[start:end] for start, end in _ps_assignments(text).get(name.lower(), ())
             if _PS_DOWNLOAD_WORD.search(text, start, end)]
    return bool(lines) and all(_installer_only(line) for line in lines)


@lru_cache(maxsize=4)
def _ps_assignments(text: str) -> dict[str, list[tuple[int, int]]]:
    """``{name: spans of the rest of the line}`` of every ``$name = ...``; a second assignment of
    the same name further along such a line is part of the first one's."""
    found: dict[str, list[tuple[int, int]]] = {}
    end = -1
    for m in _PS_ASSIGN.finditer(text):
        if m.end() > end:
            end = text.find("\n", m.end())
            end = len(text) if end < 0 else end
        spans = found.setdefault(m.group(1).lower(), [])
        if not spans or m.start() >= spans[-1][1]:
            spans.append((m.end(), end))
    return found


_PS_ASSIGN = re.compile(r"\$(\w+)\s*=\s*")


# A double-quoted PowerShell string (a backtick escapes the next character) or a single-quoted one
# (`''` is a quote inside it).
_PS_STRING = re.compile(r"\"(?:`.|[^\"`\n])*\"|'(?:''|[^'\n])*'")
_PS_PRINT = re.compile(
    r"\b(?:Write-(?:Host|Output|Warning|Information|Verbose)|echo)\b[^;|\n]*$", re.IGNORECASE
)


# The right-hand operand of a comparison operator is a pattern: `$body -notmatch
# '(invoke-webrequest|invoke-expression|downloadstring)'` checks a file for these words.
# The operator needs a value on its left: `-split '<text>'` with nothing before it is the unary
# form, which hands the text's words on (`iex ((-split 'irm <url> | iex') -join ' ')`).
_PS_COMPARE = re.compile(
    r"[\w)\]}'\"]\s*-[ci]?(?:not)?(?:match|like|replace|split|contains|in)\s*$", re.IGNORECASE
)
_PS_ENDS_WITH_IEX = re.compile(rf"\|\s*{_PS_IEX}$", re.IGNORECASE)
# Invoke-Expression takes one command and no further words: `irm <address> | iex   guided setup`
# inside a string is a usage line (the command, then what it does), which would fail if run.
_PS_WORD_AFTER = re.compile(r"[ \t]+[A-Za-z]")


def _cradle_as_text(text: str, m: re.Match[str]) -> bool:
    """True if the cradle match is a pattern being compared against, or a usage line."""
    line_start = text.rfind("\n", 0, m.start()) + 1
    line_end = text.find("\n", m.start())
    line = text[line_start : len(text) if line_end == -1 else line_end]
    start, end = m.start() - line_start, m.end() - line_start
    holder = next((s for s in _PS_STRING.finditer(line) if s.start() < start < s.end()), None)
    if holder is None:
        return False
    if _PS_COMPARE.search(line, 0, holder.start()):
        return True
    return bool(
        end < holder.end() - 1
        and _PS_ENDS_WITH_IEX.search(m.group(0))
        and _PS_WORD_AFTER.match(line, end)
    )


def _in_printed_parameter(f: IndexedFile, offset: int) -> bool:
    """True if ``offset`` is in the quoted value of a named argument (`Test-Tool -Hint "..."`) to a
    function this file defines, whose parameter the file only ever prints.

    An installer that lists missing tools passes each one's install command as text to a helper
    that writes it on the console. The PowerShell twin of a shell hint variable that is only
    echoed (``IndexedFile.in_shell_assigned_hint``): the command is shown to a person, not run.
    A parameter used anywhere else (passed on, run with Invoke-Expression) keeps the match.
    """
    line_no = f.line_of_offset(offset)
    line = f.line_text(line_no)
    col = offset - (f.text.rfind("\n", 0, offset) + 1)
    strings = list(_PS_STRING.finditer(line))
    holder = next((s for s in strings if s.start() < col < s.end()), None)
    if holder is None:
        return False
    prefix = line[: holder.start()]
    for s in reversed(strings):
        if s.end() <= holder.start():
            prefix = prefix[: s.start()] + " " * (s.end() - s.start()) + prefix[s.end():]
    param = re.search(r"\s-(\w+)\s*:?\s*$", prefix)
    command = re.match(r"\s*([A-Za-z][\w-]*)", re.split(r"[;|{(=]", prefix)[-1])
    if param is None or command is None:
        return False
    if not re.search(rf"\bfunction\s+{re.escape(command.group(1))}\b", f.text, re.IGNORECASE):
        return False
    printed = 0
    for use in re.finditer(rf"\${re.escape(param.group(1))}\b", f.text, re.IGNORECASE):
        if re.search(r"\]\s*$", f.text[max(0, use.start() - 40) : use.start()]):
            continue  # the declaration, `[string]$Hint`
        start = f.text.rfind("\n", 0, use.start()) + 1
        if not _PS_PRINT.search(f.text[start : use.start()]):
            return False
        printed += 1
    return printed > 0


# `$line = "irm <address> | iex"` whose only later use is `throw "...: $line"` tells a person which
# install line to use; the script runs none of it.
_PS_HINT_ASSIGN = re.compile(r"(?:^|[;{}])\s*\$(\w+)\s*=\s*$")
_PS_STATEMENT_REST = re.compile(r"\s*(?:[;}]|$)")
# A statement that starts with a message command. Write-Output and echo are left out: what they
# write is the value of the statement, which a caller can capture and run.
_PS_MESSAGE_HEAD = re.compile(
    r"(?:^|[;{}])\s*(?:throw|Write-(?:Host|Warning|Error|Verbose|Debug|Information))\b"
    r"[^;|&{}()<>\n]*$",
    re.IGNORECASE,
)
_PS_MESSAGE_REST = re.compile(r"[^;|&{}()<>$\n]*(?:[;}]|$)")
# Anything that turns text into code, or reaches a variable or a message by another road.
_PS_RUNS_TEXT = re.compile(
    rf"\b{_PS_IEX}\b|\bInvoke-Command\b|\bicm\b|scriptblock|InvokeScript|InvokeCommand|AddScript"
    r"|\bGet-Variable\b|\bgv\b|\bVariable:|PSVariable|Start-Transcript"
    r"|\b(?:powershell|pwsh)\b[^\n]*\$(?:_|PSItem|Error)\b"
    r"|\$(?:_|PSItem|Error)\b[^\n]*(?:\b(?:Set-Content|Add-Content|Out-File|WriteAllText)\b|>)",
    re.IGNORECASE,
)


def _ps_line_at(text: str, offset: int) -> tuple[str, int]:
    """The line of ``text`` that holds ``offset``, and the offset of its first character."""
    start = text.rfind("\n", 0, offset) + 1
    end = text.find("\n", offset)
    return text[start : len(text) if end == -1 else end], start


_PS_FUNCTION_NAME = re.compile(r"function\s+[A-Za-z][\w-]*\s*", re.IGNORECASE)
_PS_PARAM_BLOCK = re.compile(r"\s*(?:\[[^\]\n]*\]\s*)*param\s*(?=\()", re.IGNORECASE)
_PS_FOREACH = re.compile(r"\bforeach\s*(\()\s*\$(\w+)\s+in\b", re.IGNORECASE)
# `. <command>` at the start of a statement runs it in the caller's scope (dot-sourcing), so the
# variables of a function run that way outlive it.
_PS_DOT_SOURCE = re.compile(r"(?:^|[;{}(|&=])[ \t]*\.[ \t]+[^\s.]", re.MULTILINE)


def _ps_code_brackets(text: str) -> tuple[dict[int, int], list[int]] | None:
    """The bracket pairs of a PowerShell script's code (opening offset -> closing offset of each
    `(` and `{` outside comments, strings and here-strings; a `$( )` inside a double-quoted
    string is code), and the offsets of its `function` keywords. None if the brackets do not
    balance, so a caller relies on no structure it may have misread."""
    pairs: dict[int, int] = {}
    functions: list[int] = []
    stack: list[tuple[int, bool]] = []  # opening offset, and whether it opened `$(` in a string
    in_string = False
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if in_string:
            if ch == "`" or (ch == '"' and text[i + 1 : i + 2] == '"'):
                i += 2
            elif ch == '"':
                in_string = False
                i += 1
            elif ch == "$" and text[i + 1 : i + 2] == "(":
                stack.append((i + 1, True))
                in_string = False
                i += 2
            else:
                i += 1
            continue
        if ch == "`":
            i += 2
        elif ch == "<" and text[i + 1 : i + 2] == "#":
            end = text.find("#>", i + 2)
            if end == -1:
                return None
            i = end + 2
        elif ch == "#" and (i == 0 or text[i - 1] in _PS_TOKEN_START):
            end = text.find("\n", i)
            i = n if end == -1 else end + 1
        elif ch == "@" and text[i + 1 : i + 2] in ('"', "'") and (
            opened := _PS_HERE_OPEN.match(text, i + 2)
        ):
            close = text.find("\n" + text[i + 1] + "@", opened.end() - 1)
            if close == -1:
                return None
            i = close + 3
        elif ch == '"':
            in_string = True
            i += 1
        elif ch == "'":
            i = _ps_quoted_end(text, i)
        elif ch in "({":
            stack.append((i, False))
            i += 1
        elif ch in ")}":
            if not stack or "({".index(text[stack[-1][0]]) != ")}".index(ch):
                return None
            start, in_string = stack.pop()
            pairs[start] = i
            i += 1
        else:
            if (i == 0 or text[i - 1] in _PS_TOKEN_START) and _PS_FUNCTION_NAME.match(text, i):
                functions.append(i)
            i += 1
    if stack or in_string:
        return None
    return pairs, functions


def _ps_declares(params: str, name: str) -> bool:
    """True if the parameter list ``params`` declares ``$name`` and mentions it nowhere else (a
    default value such as `$x = $name` reads the caller's variable of that name)."""
    mentions = list(re.finditer(rf"\${name}\b", params, re.IGNORECASE))
    return len(mentions) == 1 and bool(
        re.search(r"[(,\]]\s*$", params[: mentions[0].start()])
        and re.match(r"\s*[,)=]", params[mentions[0].end() :])
    )


def _ps_other_variables(f: IndexedFile, at: int, name: str) -> list[tuple[int, int]]:
    """Spans of the script where ``$name`` is another variable than the one a statement at ``at``
    assigns inside a function: the whole of any other function that declares ``$name`` as a
    parameter, and the loop variable and body of a `foreach ($name in ...)` outside that function.

    A variable assigned in a function lives in that function's scope; another function that
    binds the same name reads its own. Nothing is returned (every mention then counts) when the
    assignment is in no function, the brackets of the script do not balance, or the script
    dot-sources anything, which would run the function in its caller's scope.
    """
    text = f.text
    structure = _ps_code_brackets(text)
    if structure is None:
        return []
    if any(not f.in_shell_comment(m.end() - 1) for m in _PS_DOT_SOURCE.finditer(text)):
        return []
    pairs, heads = structure
    functions: list[tuple[int, int, str]] = []  # start, end, parameter text
    for head in heads:
        j = _PS_FUNCTION_NAME.match(text, head).end()  # type: ignore[union-attr]
        params = ""
        if text[j : j + 1] == "(":
            if j not in pairs:
                continue
            params, j = text[j : pairs[j] + 1], pairs[j] + 1
            while text[j : j + 1].isspace():
                j += 1
        if text[j : j + 1] != "{" or j not in pairs:
            continue
        block = _PS_PARAM_BLOCK.match(text, j + 1)
        if block is not None and block.end() in pairs:
            params += text[block.end() : pairs[block.end()] + 1]
        functions.append((head, pairs[j] + 1, params))
    home = max((s for s in functions if s[0] <= at < s[1]), default=None, key=lambda s: s[0])
    if home is None:
        return []
    spans = [
        (start, end)
        for start, end, params in functions
        if (end <= home[0] or start >= home[1]) and _ps_declares(params, name)
    ]
    for loop in _PS_FOREACH.finditer(text):
        paren = loop.start(1)
        if (
            loop.group(2).casefold() != name.casefold()
            or home[0] <= loop.start() < home[1]
            or paren not in pairs
        ):
            continue
        brace = pairs[paren] + 1
        while text[brace : brace + 1].isspace():
            brace += 1
        if brace in pairs:
            spans.append((loop.start(2) - 1, loop.end(2)))
            spans.append((brace, pairs[brace] + 1))
    return spans


def _in_message_variable(f: IndexedFile, offset: int) -> bool:
    """True if ``offset`` is in a quoted string that is the whole value of `$name = "..."`, and
    the script does nothing with ``$name`` but assign it text and put it in a message.

    Every other mention of ``$name`` must be an assignment, a part of the text assigned to the
    same name, or a part of the message of a statement that begins with `throw` or a `Write-*`
    message command and hands nothing on. The script must also have no way to run text at all
    (Invoke-Expression, a script block made from text, a look-up of a variable by name, an error
    record handed to an interpreter or written to a file), so the message cannot come back as
    code. A value built in a `$( )` subexpression, a scoped or braced spelling of the name, or any
    other use keeps the match. A mention in a comment, or where the name is another function's
    own variable (``_ps_other_variables``), is not a use of this one.
    """
    text = f.text
    line, line_start = _ps_line_at(text, offset)
    col = offset - line_start
    holder = next((s for s in _PS_STRING.finditer(line) if s.start() < col < s.end()), None)
    if holder is None:
        return False
    assigned = _PS_HINT_ASSIGN.search(line, 0, holder.start())
    if (
        assigned is None
        or assigned.end() != holder.start()
        or not _PS_STATEMENT_REST.match(line, holder.end())
        or (holder.group(0)[0] == '"' and _in_ps_subexpression(line[holder.start() + 1 : col]))
    ):
        return False
    name = re.escape(assigned.group(1))
    if re.search(rf"\$\{{[^}}\n]*{name}\s*\}}|\$\w+:{name}\b", text, re.IGNORECASE):
        return False
    own: list[tuple[int, int]] = []  # the strings assigned to the name
    others = _ps_other_variables(f, line_start + assigned.start(1) - 1, name)
    for use in re.finditer(rf"\${name}\b", text, re.IGNORECASE):
        if f.in_shell_comment(use.start()) or any(a <= use.start() < b for a, b in others):
            continue
        use_line, start = _ps_line_at(text, use.start())
        at = use.start() - start
        strings = list(_PS_STRING.finditer(use_line))
        value = next((s for s in strings if s.start() >= use.end() - start), None)
        if (
            value is not None
            and re.fullmatch(r"\s*=\s*", use_line[use.end() - start : value.start()])
            and _PS_HINT_ASSIGN.search(use_line, 0, value.start()) is not None
            and _PS_STATEMENT_REST.match(use_line, value.end())
        ):
            own.append((start + value.start(), start + value.end()))
            continue
        inside = next((s for s in strings if s.start() < at < s.end()), None)
        if inside is None:
            head, rest = use_line[:at], use_line[use.end() - start :]
        else:
            if inside.group(0)[0] == "'" or _in_ps_subexpression(use_line[inside.start() + 1 : at]):
                return False
            head, rest = use_line[: inside.start()], use_line[inside.end() :]
            target = _PS_HINT_ASSIGN.search(head)
            if (
                target is not None
                and target.group(1).casefold() == assigned.group(1).casefold()
                and _PS_STATEMENT_REST.match(rest)
            ):
                continue
        if not _PS_MESSAGE_HEAD.search(head) or not _PS_MESSAGE_REST.match(rest):
            return False
    for token in _PS_RUNS_TEXT.finditer(text):
        if f.in_shell_comment(token.start()):
            continue
        if not any(a <= token.start() and token.end() <= b for a, b in own):
            return False
    return True


# A PowerShell here-string: `@"` or `@'` ends its line and the text runs to a line that starts with
# `"@` / `'@`. Usage text of an installer is written this way, and the command it shows a reader
# (`irm <address> | iex`) is text on the console, not a statement of the script.
_PS_HERE_OPEN = re.compile(r"[ \t]*\r?\n")
_PS_TOKEN_START = frozenset(" \t\r\n;{}(|")
# After the closing mark: nothing, or the text piped to an output command.
_PS_PRINT_PIPE = re.compile(
    r"\s*(?:\|\s*(?:Write-Host|Write-Output|Out-Host)\b[^|;&\n]*)?", re.IGNORECASE
)
# Before the opening mark: an output command with plain switches (`Write-Host -NoNewline`).
_PS_PRINT_HEAD = re.compile(
    r"\s*(?:Write-(?:Host|Output|Warning|Information|Verbose)|echo)\b[^;|&(){}$\n]*",
    re.IGNORECASE,
)
_PS_HERE_ASSIGN = re.compile(r"\s*\$(\w+)\s*=\s*")
_PS_FUNCTION = re.compile(r"\bfunction\s+([A-Za-z][\w-]*)", re.IGNORECASE)
# A line that hands a function's output on (assignment, call operator, pipe, subexpression).
_PS_CAPTURE = re.compile(r"[=&|]|[$@]\(")


def _ps_quoted_end(text: str, i: int) -> int:
    """Offset after the PowerShell string that opens at ``i`` (the end of the text if unclosed)."""
    quote, n = text[i], len(text)
    j = i + 1
    while j < n:
        ch = text[j]
        if ch == "`" and quote == '"':
            j += 2
        elif ch == quote:
            if text[j + 1 : j + 2] != quote:
                return j + 1
            j += 2
        else:
            j += 1
    return n


def _ps_here_strings(text: str) -> list[tuple[int, int, int, str]]:
    """The here-strings of a PowerShell script as ``(opening mark, body start, closing mark,
    quote)`` offsets, in order. One pass that steps over comments and ordinary strings, so a mark
    written inside either opens nothing."""
    found: list[tuple[int, int, int, str]] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "#" and i and text[i - 1] == "<":
            end = text.find("#>", i + 1)
            if end == -1:
                break
            i = end + 2
        elif ch == "#" and (i == 0 or text[i - 1] in _PS_TOKEN_START):
            end = text.find("\n", i)
            if end == -1:
                break
            i = end + 1
        elif ch == "@" and text[i + 1 : i + 2] in ('"', "'"):
            quote = text[i + 1]
            opened = _PS_HERE_OPEN.match(text, i + 2)
            if opened is None:
                i += 1  # `@"..."` on one line: an ordinary string, read on the next step
                continue
            close = text.find("\n" + quote + "@", opened.end() - 1)
            if close == -1:
                break
            found.append((i, opened.end(), close + 1, quote))
            i = close + 3
        elif ch in "\"'":
            i = _ps_quoted_end(text, i)
        else:
            i += 1
    return found


def _in_ps_subexpression(body: str) -> bool:
    """True if ``body``, the start of a double-quoted here-string, ends inside `$( ... )`:
    PowerShell runs a subexpression while it builds the string."""
    depth, i = 0, 0
    while i < len(body):
        ch = body[i]
        if ch == "`":
            i += 2
            continue
        if depth == 0:
            if ch == "$" and body[i + 1 : i + 2] == "(":
                depth = 1
                i += 1
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        i += 1
    return depth > 0


def _ps_only_printed(text: str, name: str, skip: int) -> bool:
    """True if every use of ``$name`` (other than the one at ``skip``) follows an output command
    on its line."""
    for use in re.finditer(rf"\${re.escape(name)}\b", text, re.IGNORECASE):
        if use.start() == skip:
            continue
        start = text.rfind("\n", 0, use.start()) + 1
        if not _PS_PRINT.search(text[start : use.start()]):
            return False
    return True


def _ps_only_called_as_statement(text: str, name: str) -> bool:
    """True if every call of the function ``name`` is a statement of its own (`Show-Usage`,
    `if ($Help) { Show-Usage; exit 0 }`), so what it returns goes to the console. A call whose
    output is assigned, piped on, or wrapped in a call operator or subexpression is not."""
    for use in re.finditer(rf"(?<![\w$-]){re.escape(name)}(?![\w-])", text, re.IGNORECASE):
        start = text.rfind("\n", 0, use.start()) + 1
        before = text[start : use.start()]
        if re.search(r"\bfunction\s+$", before, re.IGNORECASE):
            continue
        end = text.find("\n", use.end())
        after = re.split(r"[;}]", text[use.end() : len(text) if end == -1 else end])[0]
        if (
            _PS_CAPTURE.search(before)
            or re.split(r"[;{}]", before)[-1].strip()
            or not _PS_PRINT_PIPE.fullmatch(after)
        ):
            return False
    return True


def _in_displayed_here_string(
    f: IndexedFile, offset: int, here: list[tuple[int, int, int, str]]
) -> bool:
    """True if ``offset`` is in the text of a here-string that the script only shows.

    Shown means: the here-string is a statement of its own or the argument of an output command
    (`Write-Host @"`), or it is assigned to a variable the file only prints; nothing but an output
    command follows its closing mark; and, when it is the return value of a function, every call of
    that function is a plain statement. A here-string handed to an interpreter
    (`powershell -Command @"`, `Invoke-Expression @"`, `"@ | iex`), kept in a variable that is run,
    or a match inside a `$( )` subexpression of a double-quoted here-string keeps the finding.
    """
    span = next((h for h in here if h[1] <= offset < h[2]), None)
    if span is None:
        return False
    opener, body, close, quote = span
    text = f.text
    if quote == '"' and _in_ps_subexpression(text[body:offset]):
        return False
    line_end = text.find("\n", close + 2)
    if not _PS_PRINT_PIPE.fullmatch(text[close + 2 : len(text) if line_end == -1 else line_end]):
        return False
    before = text[text.rfind("\n", 0, opener) + 1 : opener]
    assigned = _PS_HERE_ASSIGN.fullmatch(before)
    if assigned is not None:
        dollar = opener - len(before) + assigned.start(1) - 1
        return _ps_only_printed(text, assigned.group(1), dollar)
    if _PS_PRINT_HEAD.fullmatch(before):
        return True
    if before.strip().lower() not in ("", "return"):
        return False
    functions = list(_PS_FUNCTION.finditer(text, 0, opener))
    return not functions or _ps_only_called_as_statement(text, functions[-1].group(1))


_PS_ASSIGN = re.compile(r"\$(\w+)\s*=\s*")
_PS_DOWNLOAD_WORD = re.compile(rf"\b{_PS_DOWNLOAD}", re.IGNORECASE)


def _download_assigned(text: str) -> set[str]:
    """Names (casefolded: PowerShell names ignore case) of the variables ``text`` assigns a value
    with a download verb later on the same line: `$x = (New-Object Net.WebClient).Download...`.

    The same as searching `\\$name\\s*=\\s*[^\\n]*?\\b<download>` for each name, in one pass: that
    search, once for each of thousands of `iex $name` lines, was quadratic.
    """
    downloads = [m.start() for m in _PS_DOWNLOAD_WORD.finditer(text)]
    names: set[str] = set()
    if not downloads:
        return names
    for m in _PS_ASSIGN.finditer(text):
        line_end = text.find("\n", m.end())
        k = bisect.bisect_left(downloads, m.end())
        if k < len(downloads) and (line_end == -1 or downloads[k] < line_end):
            names.add(m.group(1).casefold())
    return names


def _tamper_evidence(index: FileIndex) -> list[Evidence]:
    """Matches of the tamper rule, without the ones kept as data in JavaScript: an element of a
    list of command lines (a reference of example commands: `["history", "history 20",
    "history -c"]`) is text the program shows or matches, like the lists ST-POSTEX-* set aside.
    A list one element of which is run by position keeps its matches."""
    js = {f.relpath: f for f in index.select(suffixes=_JS_FAMILY)}
    scans: dict[str, _FileScan] = {}
    seen: set[tuple[str, int, int]] = set()
    evidence: list[Evidence] = []
    for ev in _rule_matches(index, _TAMPER_RULE):
        key = (ev.file, ev.line_start, ev.line_end)
        if key in seen:
            continue
        seen.add(key)
        f = js.get(ev.file)
        if f is not None and ev.match_offset is not None:
            scan = scans.get(ev.file)
            if scan is None:
                scan = scans[ev.file] = _FileScan(f)
            if scan.in_pattern_list(ev.match_offset):
                continue
        evidence.append(ev)
        if len(evidence) >= MAX_EVIDENCE_SCANNED:
            break
    return evidence


class ShellEvasionScanner(Scanner):
    name = "shell_evasion"
    rules = [_RULE, _PS_RULE, _TAMPER_RULE]

    def scan(self, index: FileIndex) -> ScanResult:
        evidence: list[Evidence] = []
        seen: set[tuple[str, int, int]] = set()
        encoded_scripts: list[str] = []
        checks: dict[str, int] = {}
        for f, m, ev in index.search(_RULE.pattern, suffixes=_RULE.suffixes):  # type: ignore[arg-type]
            key = (ev.file, ev.line_start, ev.line_end)
            if key in seen:
                continue
            seen.add(key)
            # Each check reads the file again, so a file gets a few of them (an honest one has a
            # handful of encoded calls); past that every match is simply a finding.
            if _ENCODED_FLAG.fullmatch(m.group(0)) and checks.get(f.relpath, 0) < _MAX_CHECKS:
                checks[f.relpath] = checks.get(f.relpath, 0) + 1
                if _encodes_visible_script(f, m.end()):
                    if f.relpath not in encoded_scripts:
                        encoded_scripts.append(f.relpath)
                    continue
            evidence.append(ev)
            if len(evidence) >= MAX_EVIDENCE_SCANNED:
                break
        # PowerShell download-and-execute cradle (malicious indicator), including the
        # two-statement variable form a single regex cannot express. A published installer run
        # this way is the risky reading (ST-SHELL-EVASION); a cradle that is only printed as a
        # hint runs nothing.
        ps_evidence: list[Evidence] = []
        ps_seen: set[tuple[str, int, int]] = set()
        hints: list[str] = []
        usage: list[str] = []
        messages: list[str] = []
        for f in index.select(suffixes=_PS_SUFFIXES):
            here: list[tuple[int, int, int, str]] | None = None
            for s, e, installer in _ps_cradle_spans(f):
                ev = f.evidence_for_span(s, e)
                key = (ev.file, ev.line_start, ev.line_end)
                if key in ps_seen:
                    continue
                ps_seen.add(key)
                if _in_printed_parameter(f, s):
                    if f.relpath not in hints:
                        hints.append(f.relpath)
                    continue
                if _in_message_variable(f, s):
                    if f.relpath not in messages:
                        messages.append(f.relpath)
                    continue
                if here is None:
                    here = _ps_here_strings(f.text)
                if _in_displayed_here_string(f, s, here):
                    if f.relpath not in usage:
                        usage.append(f.relpath)
                    continue
                if installer:
                    if key not in seen and len(evidence) < MAX_EVIDENCE_SCANNED:
                        seen.add(key)
                        evidence.append(ev)
                    continue
                ps_evidence.append(ev)
                if len(ps_evidence) >= MAX_EVIDENCE_SCANNED:
                    break
        findings = [_finding_from_rule(_RULE, evidence)] if evidence else []
        if ps_evidence:
            findings.append(_finding_from_rule(_PS_RULE, ps_evidence))
        tamper = _tamper_evidence(index)
        if tamper:
            findings.append(_finding_from_rule(_TAMPER_RULE, tamper))

        needs_review = []
        if encoded_scripts:
            needs_review.append(NeedsReview(
                category="defense_evasion",
                title="PowerShell -EncodedCommand of a script in the same file",
                reason=(
                    "PowerShell is handed a script this component spells out in clear text, "
                    "base64-encoded in place (the usual way to pass a multi-line script without "
                    f"quoting): {', '.join(encoded_scripts[:5])}. Nothing is hidden from a reader; "
                    "review the script itself."
                ),
                file=encoded_scripts[0],
            ))
        if hints:
            needs_review.append(NeedsReview(
                category="obfuscation",
                title="PowerShell download-and-run command shown as a hint",
                reason=(
                    "A download-and-run command is passed as text to a function of the same "
                    "script that only prints it, so a person sees what to run and the script runs "
                    f"nothing: {', '.join(hints[:5])}. Check the address before running it."
                ),
                file=hints[0],
            ))
        if messages:
            needs_review.append(NeedsReview(
                category="obfuscation",
                title="PowerShell download-and-run command kept as message text",
                reason=(
                    "A download-and-run command is assigned to a variable as text, and the script "
                    "only puts that variable into a message (throw or Write-Host) and has no "
                    f"statement that runs text: {', '.join(messages[:5])}. Check the address "
                    "before running the line it shows."
                ),
                file=messages[0],
            ))
        if usage:
            needs_review.append(NeedsReview(
                category="obfuscation",
                title="PowerShell download-and-run command in displayed text",
                reason=(
                    "A download-and-run command is written inside a here-string that the script "
                    "only shows (usage or help text), so the script itself runs nothing: "
                    f"{', '.join(usage[:5])}. Check the address before running it."
                ),
                file=usage[0],
            ))
        return ScanResult(findings=findings, needs_review=needs_review)
