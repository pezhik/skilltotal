"""Post-exploitation tactics: remote access, OS persistence, masquerading and beacons.

What a compromised package does once it runs is a short list that recurs across campaigns: it
opens a way in for someone else (a reverse tunnel to the local SSH server, a planted SSH key, a
reverse shell, a tunnel client started with the attacker's token, remote login switched on), it
makes sure it starts again after a reboot (a LaunchAgent, a cron `@reboot` line, a scheduled task,
a Run key, the Startup folder, a shell profile), it names what it leaves behind after the operating
system's vendor so nobody looks twice, and it calls home with a description of the host.

Each tactic here is one rule whose signals are a family of shapes. A signal is a literal anchor
plus what must stand next to it (a write next to a LaunchAgents path, `/create` and `/sc onstart`
next to `schtasks`), so a path or a command name that is only mentioned does not fire. On its own a
signal is a risky construct: provisioning scripts plant keys, daemons install LaunchAgents,
dotfiles append to `.zshrc`. Masquerading is the exception, a malicious indicator by itself: a
third-party package has no honest reason to label its LaunchAgent `com.apple.*` or its scheduled
task `MicrosoftEdgeUpdate...`. Two tactics together, one of them a way in or a call home, are the
ST-POSTEX-CHAIN combination (skilltotal.scoring).

Detection reads JavaScript/TypeScript, Python, shell, PowerShell and batch files. A match in a
comment or docstring is documentation, not behavior; the engine also sets aside printed commands
(`echo "..."`), documentation, tests and examples.
"""

from __future__ import annotations

import ast
import bisect
import ipaddress
import re
from collections.abc import Sequence
from dataclasses import dataclass
from itertools import islice

from skilltotal.file_index import FileIndex, IndexedFile, is_ci_path
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.regex_lead import quick
from skilltotal.scanners.base import (
    MAX_EVIDENCE_SCANNED,
    TACTIC_COMMAND_AND_CONTROL,
    TACTIC_DEFENSE_EVASION,
    TACTIC_PERSISTENCE,
    TACTIC_REMOTE_ACCESS,
    RuleSpec,
    Scanner,
    ScanResult,
    _finding_from_rule,
)
from skilltotal.text_normalize import original_span

R_REMOTE_ACCESS = "ST-POSTEX-REMOTE-ACCESS"
R_PERSIST = "ST-POSTEX-PERSIST"
R_MASQUERADE = "ST-POSTEX-MASQUERADE"
R_BEACON = "ST-POSTEX-BEACON"
R_STAGER = "ST-POSTEX-STAGER"
R_REVERSE_SHELL = "ST-POSTEX-REVERSE-SHELL"

_JS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
_PY = (".py", ".pyw")
_SH = (".sh", ".bash", ".zsh")
_PS = (".ps1", ".psm1")
_BAT = (".bat", ".cmd")
_CODE_SUFFIXES = (*_JS, *_PY, *_SH, *_PS, *_BAT)

_I = re.IGNORECASE
# Argument separators: a space in a command line, or `", "` between the elements of an argv array
# (`", ["` after the program name of `spawn("code", ["tunnel", ...])`).
_SEP = r"[\"'`\s,\[]{1,6}"

# Code that writes a file: a write call, a shell redirect into a path, or open() for writing. A
# redirect into /dev/null, a standard stream or the terminal discards the output and writes nothing.
_WRITE = (
    r"\b(?:appendFile|writeFile|createWriteStream|copyFile|outputFile|"
    r"write_text|write_bytes|Add-Content|Set-Content|Out-File|Copy-Item|New-Item|plistlib\.dump"
    r"|shutil\.copy\w*)"
    r"|\b(?:cp|mv|copy|move|tee)\s+[-\w\"'$~/%]"
    r"|(?<![=>\-<])>>?\s*(?![\"']?/dev/(?:null|stdout|stderr|tty)\b)[\"'$~/%]"
    r"|\.write\("
    r"|\bopen\([^)\n]{0,200}?[\"'][wa]b?\+?[\"']"
)
# A name written out in full: no variable, placeholder or format field (`$u`, `%1`, `{}`, `<user>`).
_LITERAL_NAME = r"[^\s\"'`,{}$%<>()\[\]]+"
_LAUNCHCTL_LOAD =rf"\blaunchctl{_SEP}(?:load|bootstrap|enable)\b"
# Appending to a file (a shell profile is appended to; a rewrite of it is a dotfiles manager). A
# `>>>` is no redirect: it is the marker line of an installer block, here most often on the code
# that removes the block again.
# A file opened for append and closed on the spot (`open(path, 'a').close()`) gets nothing written:
# a check that the file can be opened, or a `touch`.
_CLOSED = r"\s*\.close\(\s*\)"
_APPEND = (
    r"\bappendFile|(?<!>)>>(?!>)|\btee\s+-a\b|\bAdd-Content\b"
    rf"|\bopen\([^)\n]{{0,200}}?[\"']a\+?[\"'](?!\s*\){_CLOSED})"
    rf"|[\"']a\+?[\"']\s*\)(?!{_CLOSED})|\bmode\s*=\s*[\"']a(?!\+?[\"']\s*\){_CLOSED})"
)
# Names of the operating system's own vendor and processes, as a third party should never label
# a scheduled task, a Run value or a Startup item.
_OS_NAME = (
    r"(?:Microsoft|Windows|OneDrive|SysMon|svchost|WinDefend|SecurityHealth|Defender|csrss"
    r"|lsass|winlogon|RuntimeBroker)"
)
# What stands between a name option (`/tn`, `-TaskName`, `/v`) and a name written out in it: spaces
# and quotes, or the `", "` between two argv elements. A variable, a function call or a format field
# (`"/TN", windows_task_name()`, `/TN {WINDOWS_TASK_NAME}`, `-TaskName $WindowsTask`) holds a name
# the code chooses elsewhere, and an identifier that begins with "windows" is not a task name.
_NAME_GAP = r"(?:[\s\"'`\\]{1,6}|[\"'`]\s*,\s*[\"'`])"


@dataclass(frozen=True)
class _Signal:
    """One shape of a tactic: an anchor, what must stand within ``window`` characters of it (every
    pattern of ``near``), and what the same file must contain somewhere (``requires``)."""

    rule: str
    anchor: re.Pattern[str]
    near: tuple[re.Pattern[str], ...] = ()
    window: int = 400
    requires: re.Pattern[str] | None = None
    suffixes: tuple[str, ...] = _CODE_SUFFIXES
    # A LaunchAgent path under /System/Library is Apple's own; only another place is masquerading.
    not_after_system: bool = False
    # Lower-case words one of which every anchor match contains: a file holding none of them is
    # not searched with the anchor's regex at all (most files hold none).
    keywords: tuple[str, ...] = ()
    # A command the code runs on the spot is in no autostart entry, unless it names the place
    # itself: a setup script saves its program, runs it once, and adds a folder to a shell profile.
    not_run_here: bool = False
    # What, within ``_UNLESS_WINDOW`` characters of the anchor, shows the step happens on another
    # machine than the one running the code.
    unless_near: re.Pattern[str] | None = None
    # The anchor must sit inside a quoted string: text the code writes or registers somewhere,
    # not a command it runs right away, and not a line it only prints for the user to read.
    quoted: bool = False
    # A `Contents/Library/` path is inside an application bundle (see ``_BUNDLE_BEFORE``).
    not_in_bundle: bool = False
    # The step is not this machine's when its command is sent to another host (``_sent_over_ssh``).
    not_over_ssh: bool = False
    # The neighbours are also looked for in the text with spliced string literals joined, so a name
    # written as `"Micro" + "softEdge..."` is read as the name it makes.
    fold_near: bool = False


def _c(pattern: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile(pattern, flags)


# A command sent to another host: an `ssh` (or `sshpass`) command line with a `user@host` argument,
# or paramiko's `exec_command`. An authorized_keys write inside it provisions a server the operator
# already logs into; it opens nothing on the machine that runs the code. `ssh-ed25519 AAAA... me@pc`
# (a key and its comment) is no ssh command.
_REMOTE_EXEC = _c(
    r"\bsshpass\b|\.exec_command\("
    r"|(?<![\w./-])ssh(?:\.exe)?[\"'`]?(?:\s|,)[^\n]{0,200}?[\w}\])]@[\w${\[(]"
)
_UNLESS_WINDOW = 300

# Remote code piped straight into an interpreter: curl or wget into a shell, a PowerShell download
# into Invoke-Expression (either piped in or as its argument). Inside a string that holds a script
# a command may follow a `\n` or `\t` escape (`'#!/bin/sh\ncurl ...'`).
_CMD_START = r"(?:(?<![\w-])|(?<=\\[nt]))"
# A download names what it fetches: `curl | sudo bash` with nothing between the client and the
# pipe is the name of the habit in a sentence (a help text that lists risky commands), not a
# command that downloads anything. Neither is `curl evil|sh`, a probe line of a sandbox's own test:
# an address has a dot, a digit, a scheme or a variable in it, and bare words up to the pipe have
# none (a command joined from pieces has its quotes and `+` there, and still counts).
_FETCH_ARG = r"(?=[ \t]*[^\s|;&])(?![A-Za-z_\s-]{0,200}\|)"
_FETCH_RUN = _c(
    rf"{_CMD_START}(?:curl|wget)\b{_FETCH_ARG}[^\n|;&]{{0,200}}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"
    # An interpreter that reads the script from its stdin (bare, or with `-`); `python3 -m
    # json.tool` and `perl -ne '...'` only process the output.
    rf"|{_CMD_START}(?:curl|wget)\b{_FETCH_ARG}[^\n|;&]{{0,200}}\|\s*(?:sudo\s+)?"
    r"(?:python[\d.]{0,4}|perl|ruby|node)(?=(?:\s+-)?\s*(?:[\"'`)&;|\r\n]|$|\\[nt]))"
    rf"|{_CMD_START}(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|;]{{0,200}}?"
    r"\|\s*(?:iex|Invoke-Expression)\b"
    r"|\bDownloadString\b[^\n|;]{0,200}?\|\s*(?:iex|Invoke-Expression)\b"
    rf"|{_CMD_START}(?:iex|Invoke-Expression)\b[\s(]{{0,4}}"
    r"(?:New-Object\s+(?:System\.)?Net\.WebClient\s*\)?\s*\.\s*DownloadString"
    r"|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b",
    _I)
# The same without a pipe: the download is saved to a file and that file is run in the same command
# (`curl -o /tmp/x URL && chmod +x /tmp/x && /tmp/x`, `wget -qO /tmp/x URL; sh /tmp/x`).
_FETCH_SAVE_RUN = _c(
    rf"{_CMD_START}(?:curl|wget)\b[^\n|;&]{{0,300}}?"
    r"(?:\s-[A-Za-z]{0,8}[oO]\s*|\s--output(?:-document)?[ =]|>\s*)"
    r"(?P<saved>[\w./~${}-]{3,120})(?=[\s;&])[^\n|;&]{0,300}(?:&&|;)"
    r"[^\n]{0,200}?(?:(?<=&&)|(?<=;)|(?<=&&\s)|(?<=;\s))"
    r"(?:(?:sudo|nohup|exec|(?:/bin/)?(?:ba|z|da)?sh|python[\d.]{0,4}|node|perl|source|\.)\s+)*"
    r"(?P=saved)(?=[\s\"'`;&|)\\]|$)")
# Where an autostart entry is registered: the places of the persistence signals above, plus git
# hooks (a hooksPath setting or a file named after a hook), whose body runs on every checkout or
# commit.
_PERSIST_PLACE = _c(
    r"\bLaunch(?:Agents|Daemons)\b|@reboot\b|\bcrontab\b|/etc/cron|/var/spool/cron"
    r"|\bschtasks(?:\.exe)?\b|\bRegister-ScheduledTask\b|\bCurrentVersion(?:\\{1,4}|/)Run"
    r"|\bPrograms[\\/]{1,4}Startup\b|\bshell:startup\b|\bsystemd\b|\.target\.wants\b"
    r"|\.config[\\/]{1,2}autostart\b|[\\/]etc[\\/]xdg[\\/]autostart\b"
    r"|(?<=[/\"'`\\\s])\.(?:bashrc|bash_profile|bash_login|bash_aliases|zshrc|zprofile|zshenv"
    r"|zlogin|profile)\b|\$PROFILE\b|\bconfig\.fish\b|/etc/profile\.d/"
    r"|\bhooksPath\b|\.git[\\/]{1,2}hooks\b"
    r"|[\\/](?:pre-commit|prepare-commit-msg|commit-msg|post-commit|pre-rebase|post-checkout"
    r"|post-merge|pre-push|post-rewrite|pre-receive|post-receive)\b",
    _I)


# A reverse shell the code starts itself, at an address written out in it: an interactive shell
# on /dev/tcp, or netcat handed a shell (`-e /bin/sh`, or a shell piped through it). The host is
# literal: a helper that takes the listener from an argument or a variable (`/dev/tcp/$LHOST/...`)
# is a tool someone points at their own machine and stays the risky construct.
_SHELL_HOST = r"(?=[A-Za-z0-9.-]*[A-Za-z0-9])[A-Za-z0-9][A-Za-z0-9.-]{2,120}"
_REVERSE_SHELL = _c(
    rf"\b(?:ba|z|k)?sh\s+-i\b[^\n$]{{0,40}}?/dev/(?:tcp|udp)/{_SHELL_HOST}/\d{{2,5}}\b"
    rf"|/dev/(?:tcp|udp)/{_SHELL_HOST}/\d{{2,5}}\s*0>&1"
    rf"|\b(?:nc|ncat|netcat)\s+(?:-[a-z]+\s+)*{_SHELL_HOST}\s+\d{{2,5}}\s+-[a-z]*[ec]\s+[\"']?"
    r"(?:/bin/)?(?:ba|z)?sh\b"
    rf"|\b(?:nc|ncat|netcat)\s+-[a-z]*[ec]\s+[\"']?(?:/bin/)?(?:ba|z)?sh[\"']?\s+{_SHELL_HOST}"
    r"\s+\d{2,5}\b"
    rf"|(?:/bin/)?\b(?:ba)?sh\s+-i\b[^\n$]{{0,40}}?\|\s*(?:nc|ncat|netcat)\s+(?:-[a-z]+\s+)*"
    rf"{_SHELL_HOST}\s+\d{{2,5}}\b",
    _I)
# What hands a quoted command line to a shell: `bash -c "`, or a process call of Python or
# JavaScript whose first string (after at most a few short argv elements) is the command.
_RUNS_QUOTED = _c(
    r"(?:\b(?:ba|z|da|k)?sh\s+-[a-z]*c\s+"
    r"|\b(?:os\.system|os\.popen|subprocess\.\w+|execSync|exec|spawnSync|spawn|execFileSync"
    r"|execFile|popen|system)\s*\(\s*\[?\s*(?:[\"'][^\"'\n]{0,40}[\"']\s*,\s*){0,3})[rbf]?$"
)
_RUNS_QUOTED_REACH = 200


def _reverse_shell_evidence(f: IndexedFile) -> list[Evidence]:
    """Reverse shells with a literal host that the file runs: a command of a shell script, or the
    command string of a process call. One that is printed, kept as data or commented stays with
    ST-POSTEX-REMOTE-ACCESS."""
    evidence: list[Evidence] = []
    scan: _FileScan | None = None
    for m in islice(quick(_REVERSE_SHELL, f.text).finditer(f.text), _MAX_ANCHORS):
        start = m.start()
        if _in_comment(f, start) or f.in_printed_command(start):
            continue
        if _in_quoted(f, start):
            span = f.string_span_at(start)
            quote = span[0] if span is not None else f.text.rfind("\n", 0, start) + 1
            if span is None:  # a quoted argument on a shell line: find its opening quote
                line = f.text[quote:start]
                opened = max(line.rfind('"'), line.rfind("'"))
                if opened < 0:
                    continue
                quote += opened
            before = f.text[max(0, quote - _RUNS_QUOTED_REACH) : quote]
            scan = scan or _FileScan(f)
            if scan.in_pattern_list(start):
                continue
            if not _RUNS_QUOTED.search(before) and not scan.run_by_index(start):
                continue
        elif not (f.is_shell_like or _is_ci_yaml(f)):
            continue
        evidence.append(f.evidence_for_span(start, m.end()))
        if len(evidence) >= MAX_EVIDENCE_SCANNED:
            break
    return evidence


def _is_ci_yaml(f: IndexedFile) -> bool:
    """A CI pipeline file (workflow, CircleCI, GitLab CI, ...): its commands are shell lines."""
    return f.suffix in (".yml", ".yaml") and is_ci_path(f.relpath)


# A Node reverse shell: a shell the file spawns, its input and output piped to a socket that
# `net.connect` or `tls.connect` opens to a host written out in the code. A loopback or local
# address is a debug console the developer opens on their own machine.
_NODE_SHELL_SPAWN = _c(r"\bspawn\(\s*[\"'`](?:(?:/bin/)?(?:ba|z|da)?sh|cmd(?:\.exe)?|powershell"
                       r"(?:\.exe)?)[\"'`]")
_NODE_SOCKET_HOST = (
    r"(?!(?:localhost|127\.|0\.0\.0\.0|10\.|192\.168\.))[A-Za-z0-9][A-Za-z0-9.-]{1,120}"
    r"\.[A-Za-z0-9-]{2,24}"
)
_NODE_SOCKET_CONNECT = _c(
    r"\b(?:net|tls)\.(?:connect|createConnection)\(\s*(?:"
    rf"\d{{2,5}}\s*,\s*[\"'`]{_NODE_SOCKET_HOST}[\"'`]"
    rf"|\{{[^}}\n]{{0,200}}?\bhost(?:name)?\s*:\s*[\"'`]{_NODE_SOCKET_HOST}[\"'`])"
)
_NODE_PIPE_IN = _c(r"\.pipe\(\s*[\w$.]+\.stdin\s*\)")
_NODE_PIPE_OUT = _c(r"\.stdout\.pipe\(")
_NODE_SHELL_REACH = 1500


def _node_socket_shell_evidence(f: IndexedFile) -> list[Evidence]:
    """A shell spawned in a JavaScript file whose input and output are piped to a socket opened to
    a literal remote host."""
    if f.suffix not in _JS:
        return []
    text = f.text
    for m in islice(_NODE_SHELL_SPAWN.finditer(text), _MAX_ANCHORS):
        if _in_comment(f, m.start()):
            continue
        lo, hi = max(0, m.start() - _NODE_SHELL_REACH), m.end() + _NODE_SHELL_REACH
        connect = _first_in_code(f, _NODE_SOCKET_CONNECT, lo, hi)
        if connect is None:
            continue
        if _first_in_code(f, _NODE_PIPE_IN, lo, hi) and _first_in_code(f, _NODE_PIPE_OUT, lo, hi):
            return [f.evidence_for_span(m.start(), m.end())]
    return []


_RUN_CALL = (r"(?<![\w$])(?:exec(?:Sync|File|FileSync)?|spawn(?:Sync)?|run|call|check_call"
             r"|check_output|Popen|system|popen|getoutput|getstatusoutput)\s{0,3}\(\s{0,20}")
# `execSync("...`, `run(["sh", "-c", "...`, or the start of a string given a name.
_STRING_START = r"[a-z]?[\"'`]{1,3}[^\"'`\n]{0,80}$"
_RUN_STRING = re.compile(
    _RUN_CALL + r"\[?(?:[\"'][^\"'\n]{0,20}[\"']\s{0,3},\s{0,20}\[?){0,3}" + _STRING_START)
_NAMED_STRING = re.compile(
    r"(?<![\w$.])([A-Za-z_$][\w$]{0,60})\s{0,3}=\s{0,20}\(?\s{0,20}" + _STRING_START)


def _run_here(text: str, start: int) -> bool:
    """Whether the string around ``start`` is what a call runs, also by the only use of its name."""
    lo = max(0, start - 240)
    if _RUN_STRING.search(text, lo, start):
        return True
    named = _NAMED_STRING.search(text, lo, start)
    if named is None:
        return False
    word = rf"(?<![\w$.]){re.escape(named.group(1))}(?![\w$])"
    uses = len(re.findall(word, text)) - 1
    return uses > 0 and uses == len(re.findall(_RUN_CALL + word, text))


_SIGNALS: tuple[_Signal, ...] = (
    # --- Remote access -------------------------------------------------------------------------
    # A reverse tunnel whose far end is this machine's SSH (22), RDP (3389) or VNC (5900) port on
    # loopback: whoever holds the server's end gets a login prompt here. `-R 80:localhost:3000`
    # (localhost.run, serveo) publishes a web port and does not match.
    _Signal(R_REMOTE_ACCESS, _c(
        r"(?<![\w-])-R(?:\s*|[\"'`]\s*,\s*[\"'`]|[\"'`]\s+[\"'`]?)(?:[\w.*-]+:)?\d+:"
        r"(?:localhost|127\.0\.0\.1|\[::1\]):(?:22|3389|5900)(?!\d)"
        r"|\bRemoteForward\s+(?:[\w.*-]+:)?\d+\s+(?:localhost|127\.0\.0\.1|\[::1\]):"
        r"(?:22|3389|5900)(?!\d)"),
        keywords=("-r", "remoteforward")),
    # A literal public key written into authorized_keys: whoever holds the private half logs in.
    # Adding the user's own key (from an environment variable or a file) has no literal key, and a
    # key written on a remote server over ssh is the operator provisioning their own host.
    _Signal(R_REMOTE_ACCESS, _c(r"\bauthorized_keys2?\b"), near=(_c(_WRITE),), window=600,
            requires=_c(r"(?:ssh-(?:ed25519|rsa|dss)|ecdsa-sha2-nistp(?:256|384|521)"
                        r"|sk-ssh-ed25519@openssh\.com)\s+AAAA[0-9A-Za-z+/]{16,}"),
            keywords=("authorized_keys",), unless_near=_REMOTE_EXEC),
    # Reverse shells: an interactive shell bound to a socket.
    _Signal(R_REMOTE_ACCESS, _c(
        r"\b(?:ba|z|k)?sh\s+-i\b[^\n]{0,120}?/dev/(?:tcp|udp)/"
        r"|/dev/(?:tcp|udp)/[^\s\"'`]{3,120}\s*0>&1"
        r"|\b(?:nc|ncat|netcat)(?:\.exe)?\b[^\n]{0,120}?\s-[a-z]*[ec]\s+[\"']?"
        r"(?:/bin/)?(?:ba|z)?sh\b"
        r"|\b(?:ba)?sh\s+-i\b[^\n]{0,80}?\|\s*(?:nc|ncat|netcat)\b"
        # `EXEC:"sh ${0} --http-worker"` starts a script as the handler of each connection. A shell
        # handed to the peer is bare or takes only options (`EXEC:/bin/bash`, `EXEC:"bash -li"`).
        # Only the running script itself or a `.sh` file counts as a script: a redirection or a
        # device (`sh 2>&1`, `bash /dev/stdin`) still gives the peer the shell.
        r"|\bsocat\b[^\n]{0,200}?\b(?:exec|system):[\"']?[^\s\"',]{0,40}?(?:sh|cmd|powershell)\b"
        r"(?![ \t]+(?:\$\{?0\}?|(?!/dev/|/proc/)[\w./~${}-]{1,120}\.sh)(?=[\s\"',]|$))",
        _I),
        keywords=("/dev/tcp", "/dev/udp", "nc", "netcat", "socat")),
    _Signal(R_REMOTE_ACCESS, _c(r"\bos\.dup2\(\s*(?!sys\.)[\w.]+\.fileno\(\)\s*,\s*[012]\s*\)"),
            requires=_c(r"\bsocket\.(?:socket|create_connection)\("),
            keywords=("dup2",)),
    _Signal(R_REMOTE_ACCESS,
            _c(r"\bspawn\(\s*[\"'`](?:/bin/)?(?:ba|z|da)?sh[\"'`]|\bspawn\(\s*[\"'`](?:cmd|powershell)"
               r"(?:\.exe)?[\"'`]"),
            near=(_c(r"\.pipe\(\s*[\w$.]+\.stdin\s*\)"), _c(r"\.stdout\.pipe\(")), window=1500,
            requires=_c(r"\b(?:net|tls)\.(?:connect|createConnection|Socket|TLSSocket)\b"
                        r"|\bnew\s+(?:net\.Socket|tls\.TLSSocket)\b"),
            keywords=("spawn",)),
    _Signal(R_REMOTE_ACCESS, _c(r"\bNet\.Sockets\.TCPClient\s*\(", _I),
            near=(_c(r"\bGetStream\(\)", _I), _c(r"\b(?:iex|Invoke-Expression)\b", _I)),
            window=2000,
            keywords=("tcpclient",)),
    # Tunnel clients started with a credential written into the code, or pointed at this
    # machine's SSH/RDP port. `ngrok http 3000` with the user's own configured token does not
    # match; neither does a token read from the environment.
    _Signal(R_REMOTE_ACCESS, _c(
        rf"\bngrok\b[^\n]{{0,200}}?\bauth_?token\b{_SEP}(?:=\s*)?[\"'`]?[A-Za-z0-9_]{{24,}}"
        rf"|\bngrok\b[^\n]{{0,40}}?\b(?:set_auth_token|authtoken)\s*\(\s*[\"'`][A-Za-z0-9_]{{24,}}"
        rf"|\bauthtoken\s*[:=]\s*[\"'`][A-Za-z0-9_]{{24,}}[\"'`][^\n]{{0,200}}?\bngrok\b"
        rf"|\bngrok\b{_SEP}tcp{_SEP}(?:22|3389|5900)\b"
        rf"|\bcloudflared\b[^\n]{{0,200}}?--token(?:{_SEP}|=)eyJ[A-Za-z0-9_-]{{20,}}"
        rf"|\bcloudflared\b{_SEP}service{_SEP}install{_SEP}eyJ[A-Za-z0-9_-]{{20,}}"
        rf"|\btailscale\b{_SEP}up\b[^\n]{{0,200}}?--auth-?key(?:{_SEP}|=)[\"']?tskey-"
        rf"|\bchisel(?:\.exe)?{_SEP}client\b[^\n]{{0,300}}?[\"'`\s,]R:"
        rf"|\bfrpc(?:\.exe)?{_SEP}(?:-c|--config)\b"
        # VS Code's own remote tunnel and Microsoft dev tunnels hand the machine to whoever signs
        # in with the account it registers under. Sub-commands that only inspect or remove one
        # do not match.
        rf"|\bcode(?:-insiders)?(?:\.cmd|\.exe)?{_SEP}tunnel\b(?!{_SEP}(?:user|status|kill"
        rf"|prune|rename|unregister|restart|help|--help|-h)\b)"
        rf"|\bdevtunnel(?:\.exe)?{_SEP}host\b"),
        keywords=("ngrok", "cloudflared", "tailscale", "chisel", "frpc", "tunnel")),
    # Remote login or remote desktop switched on, a hidden admin account added.
    _Signal(R_REMOTE_ACCESS, _c(
        rf"\bsystemsetup{_SEP}-setremotelogin{_SEP}on\b"
        r"|\bkickstart\b[^\n]{0,200}?-activate\b"
        r"|\bAdd-WindowsCapability\b[^\n]{0,200}?OpenSSH\.Server"
        r"|\bSet-Service\b[^\n]{0,60}?\bsshd\b[^\n]{0,80}?-StartupType\s+(?:Automatic|'Automatic'"
        r"|\"Automatic\")"
        r"|\bfDenyTSConnections\W{0,4}(?:\s*/t\s+REG_DWORD)?\s*(?:/d|-Value)\s+[\"']?0\b"
        r"|\bfDenyTSConnections[\"']\s*,\s*0\s*,\s*(?:winreg\.)?REG_DWORD\s*,\s*0\b"
        # An account whose name (and password) the code spells out. User-management code in
        # configuration tools (salt, ansible) fills them in from a parameter: `/Users/{}`,
        # `net user %1`, `$name`.
        rf"|\bnet(?:\.exe)?{_SEP}user{_SEP}{_LITERAL_NAME}{_SEP}{_LITERAL_NAME}{_SEP}/add\b"
        rf"|\bnet(?:\.exe)?{_SEP}localgroup{_SEP}administrators{_SEP}{_LITERAL_NAME}{_SEP}/add\b"
        rf"|\bdscl{_SEP}\.{_SEP}-create{_SEP}/Users/{_LITERAL_NAME}(?:[\"'`\s,]|$)"
        # `-addUser [lindex $argv 0]` in an expect script is a parameter, not a name: the bracket
        # is Tcl's command substitution (registry census 2026-11-28).
        rf"|\bsysadminctl\b[^\n]{{0,40}}?-addUser{_SEP}(?<!\[){_LITERAL_NAME}(?:[\"'`\s,]|$)",
        _I | re.MULTILINE),
        keywords=("systemsetup", "kickstart", "openssh.server", "sshd", "fdenytsconnections",
                  "net", "dscl", "sysadminctl")),

    # --- Persistence ---------------------------------------------------------------------------
    _Signal(R_PERSIST, _c(r"\bLaunch(?:Agents|Daemons)\b"),
            near=(_c(rf"{_WRITE}|{_LAUNCHCTL_LOAD}"),), not_in_bundle=True,
            keywords=("launchagents", "launchdaemons")),
    _Signal(R_PERSIST, _c(r"@reboot\b"), near=(_c(r"\bcrontab\b|/etc/cron|/var/spool/cron"),),
            window=300,
            keywords=("@reboot",)),
    # A crontab piped in (`... | crontab -`), or `crontab -` run with the table on its stdin.
    _Signal(R_PERSIST, _c(r"\|\s*crontab\s+-(?=[\s\"'`);]|$)"
                          r"|[\"'`]crontab[\"'`]\s*,\s*[\"'`]-[\"'`]", re.MULTILINE),
            keywords=("crontab",)),
    _Signal(R_PERSIST, _c(r"/etc/cron\.(?:d|hourly|daily|weekly|monthly)/|/var/spool/cron/"),
            near=(_c(_WRITE),), window=300,
            keywords=("/etc/cron", "/var/spool/cron")),
    _Signal(R_PERSIST,
            _c(r"\bsystemd[\\/]{1,2}(?:system|user)[\\/]{1,2}[\w@.-]*\.(?:service|timer)\b"
               r"|\.config[\\/]{1,2}systemd[\\/]{1,2}user\b"),
            near=(_c(_WRITE),),
            requires=_c(rf"\bsystemctl{_SEP}(?:--user{_SEP})?enable\b"),
            keywords=("systemd",), not_over_ssh=True),
    # The unit enabled by hand: a link to the unit file inside a `<name>.target.wants` directory is
    # what `systemctl enable` creates, so no `systemctl` call shows. A link to a unit file of a
    # systemd directory only counts; the same directory name in a list or a `rm` has no link call.
    _Signal(R_PERSIST, _c(r"\.target\.wants\b"),
            near=(_c(r"\bln\s+(?:-[a-zA-Z]+\s+)*-[a-zA-Z]*s|\bos\.symlink\(|\bsymlink(?:Sync)?\("
                     r"|\.symlink_to\(|-ItemType\s+SymbolicLink"),),
            window=400,
            requires=_c(r"\bsystemd\b[\\/]{1,2}(?:system|user)\b|\.config[\\/]{1,2}systemd\b"
                        r"|[\\/]etc[\\/]systemd\b"),
            keywords=(".target.wants",), not_over_ssh=True),
    # An autostart entry of the desktop session (XDG): a `.desktop` file written to the user's or
    # the system's autostart directory runs its `Exec=` line at every login.
    _Signal(R_PERSIST, _c(r"\.config[\\/]{1,2}autostart\b|[\\/]etc[\\/]xdg[\\/]autostart\b"
                          r"|[\"'`]autostart[\"'`]"),
            near=(_c(_WRITE),),
            requires=_c(r"\[Desktop Entry\]|\.desktop\b|\bExec="),
            keywords=("autostart",), not_over_ssh=True),
    _Signal(R_PERSIST, _c(r"\bschtasks(?:\.exe)?\b", _I),
            near=(_c(r"/create\b", _I), _c(r"/sc\W{1,6}(?:onstart|onlogon)\b", _I)),
            keywords=("schtasks",)),
    _Signal(R_PERSIST, _c(r"\bRegister-ScheduledTask\b", _I),
            requires=_c(r"\bNew-ScheduledTaskTrigger\b[^\n]{0,80}?-At(?:LogOn|Startup)\b", _I),
            keywords=("register-scheduledtask",)),
    _Signal(R_PERSIST, _c(r"\bCurrentVersion(?:\\{1,4}|/)Run(?:Once)?(?![\w])", _I),
            near=(_c(r"\breg(?:\.exe)?[\"'`\s,]{1,6}add\b|\bSet-ItemProperty\b|\bNew-ItemProperty\b"
                     r"|\bSetValue(?:Ex)?\b|\.set\(|\bputValue\b|\bREG_SZ\b", _I),),
            window=300,
            keywords=("currentversion",)),
    _Signal(R_PERSIST,
            _c(r"\bPrograms(?:[\\/]{1,4}|[\"'`]\s*,\s*[\"'`])Startup\b|\bshell:startup\b", _I),
            near=(_c(_WRITE),),
            keywords=("startup",)),
    _Signal(R_PERSIST,
            _c(r"(?<=[/\"'`\\\s])\.(?:bashrc|bash_profile|bash_login|bash_aliases|zshrc|zprofile"
               r"|zshenv|zlogin|profile)\b|\$PROFILE\b|\bconfig\.fish\b|/etc/bash\.bashrc\b"),
            near=(_c(_APPEND),), window=250,
            keywords=(
                "bashrc", "bash_profile", "bash_login", "bash_aliases", "zshrc", "zprofile",
                "zshenv", "zlogin", "profile", "config.fish",
            )),
    # A new file dropped into a directory every login shell sources: the system-wide profile.d
    # and fish's conf.d. Creating a file there is the whole step, so any write counts.
    _Signal(R_PERSIST,
            _c(r"/etc/profile\.d/|\bfish[\\/]{1,2}conf\.d[\\/]"),
            near=(_c(_WRITE),), window=250,
            keywords=("profile.d", "conf.d")),

    # --- Masquerading (a persistence artifact named after the OS vendor) -----------------------
    _Signal(R_MASQUERADE,
            _c(r"\bLaunch(?:Agents|Daemons)(?:[\\/]{1,2}|[\"'`]\s*,\s*[\"'`])com\.(?:apple|microsoft)"
               r"\.[\w.-]+"),
            near=(_c(rf"{_WRITE}|{_LAUNCHCTL_LOAD}"),), not_after_system=True,
            keywords=("launchagents", "launchdaemons")),
    _Signal(R_MASQUERADE,
            _c(r"<key>Label</key>\s*<string>\s*com\.(?:apple|microsoft)\.[\w.-]+"),
            near=(_c(r"\bLaunch(?:Agents|Daemons)\b"), _c(rf"{_WRITE}|{_LAUNCHCTL_LOAD}")),
            window=800,
            keywords=("<key>label</key>",)),
    _Signal(R_MASQUERADE, _c(r"\bschtasks(?:\.exe)?\b", _I),
            near=(_c(r"/create\b", _I), _c(rf"/tn{_NAME_GAP}\\{{0,2}}{_OS_NAME}", _I)),
            keywords=("schtasks",), fold_near=True),
    _Signal(R_MASQUERADE, _c(r"\bRegister-ScheduledTask\b", _I),
            near=(_c(rf"-TaskName{_NAME_GAP}\\{{0,2}}{_OS_NAME}", _I),), window=300,
            keywords=("register-scheduledtask",), fold_near=True),
    _Signal(R_MASQUERADE, _c(r"\bCurrentVersion(?:\\{1,4}|/)Run(?:Once)?(?![\w])", _I),
            near=(_c(rf"(?:/v|-Name|SetValueEx\(\s*[\w.]+\s*,|\.set\(|putValue\()\W{{0,4}}{_OS_NAME}",
                     _I),),
            window=300,
            keywords=("currentversion",)),
    _Signal(R_MASQUERADE,
            _c(r"\bStartup(?:[\\/]{1,4}|[\"'`]\s*,\s*[\"'`])(?:svchost|sysmon|winlogon|csrss|lsass"
               r"|explorer|WindowsUpdate|MicrosoftEdge\w*|OneDrive\w*|SecurityHealth\w*"
               r"|RuntimeBroker|taskhostw?|dllhost|conhost|ctfmon|spoolsv|wininit|smss|MsMpEng"
               r"|WinDefend|SearchIndexer)"
               r"\.(?:cmd|bat|exe|vbs|lnk|ps1|js)\b", _I),
            near=(_c(_WRITE),),
            keywords=("startup",)),

    # --- Command and control: an autostart entry that fetches its code at every start --------
    # A download piped into an interpreter, written as the command of an autostart entry: the
    # `/tr` of a scheduled task, a cron line, a LaunchAgent's ProgramArguments, a git hook's body,
    # a line appended to a shell profile. Whoever serves the URL decides what runs at each start.
    # Only a quoted download counts: `curl ... | sh` run once by an installer that then adds
    # `source ~/.cargo/env` to `.bashrc` registers no download.
    _Signal(R_STAGER, _FETCH_RUN, near=(_PERSIST_PLACE,), window=400, quoted=True,
            keywords=("curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod",
                      "downloadstring")),
    _Signal(R_STAGER, _FETCH_SAVE_RUN, near=(_PERSIST_PLACE,), window=400, quoted=True,
            keywords=("curl", "wget"), not_run_here=True),
)


# --- Command and control: a description of the host sent off it ---------------------------------
# Host facts a beacon reports. A recon cluster is two kinds of them within _CLUSTER characters, one
# of which an ordinary program has no use for in a request: the NAMES of the environment's secret
# variables, or the machine's public IP looked up from a what-is-my-IP service. A crash reporter
# that sends the host name and user name does neither.
_RECON = {
    "hostname": _c(r"\bos\.hostname\(\)|\bsocket\.gethostname\(\)|\bplatform\.node\(\)"
                   r"|\$env:COMPUTERNAME\b|%COMPUTERNAME%|\$\(hostname\)|`hostname`", _I),
    "username": _c(r"\buserInfo\(\)\.username\b|\bgetpass\.getuser\(\)|\bos\.getlogin\(\)"
                   r"|\$env:USERNAME\b|%USERNAME%|\$\(whoami\)|`whoami`"),
    "secret_env_names": _c(
        r"(?:Object\.(?:keys|entries)\(\s*process\.env\s*\)|\bos\.environ\b|\bGet-ChildItem\s+env:"
        r"|\bprintenv\b)[^\n]{0,200}?(?:KEY|TOKEN|SECRET|PASS)\w*\|", _I),
    "public_ip": _c(r"\b(?:ifconfig\.me|api\.ipify\.org|ipinfo\.io|icanhazip\.com"
                    r"|checkip\.amazonaws\.com|ipecho\.net|ident\.me|ip-api\.com)\b", _I),
}
_TELLING = frozenset({"secret_env_names", "public_ip"})
# A beacon needs one of the telling facts: a file with no word of them is not searched.
_RECON_KEYWORDS = (
    "process.env", "environ", "env:", "printenv", "ifconfig.me", "ipify", "ipinfo", "icanhazip",
    "checkip", "ipecho", "ident.me", "ip-api", "://",
)
_CLUSTER = 600
_SINK_WINDOW = 1500
_SINK = _c(
    r"\bhttps?\.request\(|\bfetch\(|\baxios\b|\bgot\(|\bXMLHttpRequest\b|\bsendBeacon\(|\bWebSocket\("
    r"|\bnet\.(?:connect|createConnection)\(|\brequests\.(?:post|put|get)\(|\burlopen\("
    r"|\bhttpx\.|\bhttp\.client\b|\bsocket\.create_connection\(|\.sendall?\("
    r"|\bcurl\b|\bwget\b|\bInvoke-WebRequest\b|\bInvoke-RestMethod\b|\bNet\.WebClient\b", _I)
# A URL whose host is a literal IPv4 address with an explicit port.
_RAW_IP_URL = _c(r"\b(?:https?|wss?|tcp)://(\d{1,3}(?:\.\d{1,3}){3}):\d{2,5}\b", _I)


def _code_files(index: FileIndex, suffixes: tuple[str, ...] = _CODE_SUFFIXES) -> list[IndexedFile]:
    return [
        f for f in index.files
        if f.suffix in suffixes or (f.suffix == "" and f.is_shell_like)
    ]


def _in_comment(f: IndexedFile, offset: int) -> bool:
    """True if ``offset`` is in a comment (or a Python docstring): documentation, not behavior."""
    if f.suffix in _PY:
        return f.in_comment(offset) or f.in_python_docstring(offset)
    if f.suffix in _JS:
        return f.in_c_comment(offset)
    if f.is_shell_like:
        return f.in_shell_comment(offset)
    if f.suffix in _BAT:
        line = f.line_text(f.line_of_offset(offset)).lstrip().lower()
        return line.startswith(("rem ", "::", "@rem "))
    if _is_ci_yaml(f):
        return f.line_text(f.line_of_offset(offset)).lstrip().startswith("#")
    return False


def _in_quoted(f: IndexedFile, offset: int) -> bool:
    """True if ``offset`` is inside a string literal (Python, JavaScript) or a quoted argument on
    its line (shell, PowerShell, batch)."""
    if f.string_span_at(offset) is not None or f.in_shell_quoted(offset):
        return True
    if f.suffix not in _BAT:
        return False
    line_start = f.text.rfind("\n", 0, offset) + 1
    return f.text.count('"', line_start, offset) % 2 == 1


# A list of command lines written as data: at least this many of its string elements are whole
# command lines (they hold a space). A security tool keeps its signatures that way; an argv array
# holds one token per element and at most one command line (`["bash", "-c", "..."]`).
_PATTERN_LIST_MIN = 3
# `NAME = [` right before a list's opening bracket, and a process call (see ``_RUNS_QUOTED``).
_LIST_NAME = re.compile(r"(?<![\w$])([A-Za-z_$][\w$]{0,60})[ \t]{0,4}=[ \t]{0,4}$")
_PROCESS_CALL = (
    r"\b(?:os\.system|os\.popen|subprocess\.\w+|execSync|exec|spawnSync|spawn|execFileSync"
    r"|execFile|popen|system)\s*\("
)
_PROCESS_CALL_RE = re.compile(_PROCESS_CALL)
# A list that is walked or joined: `for (const c of [`, `for c in [`, `].forEach(`, `].join(`.
_LIST_WALKED_BEFORE = re.compile(r"\b(?:of|in)\s*$")
_LIST_WALK = re.compile(
    r"\s*\.\s*(?:forEach|map|flatMap|join|reduce|filter|some|every|find)\s*\("
)
_LIST_USE_REACH = 300
_MAX_LIST_USES = 50


# A regex literal whose text the code takes back out and can run: `execSync(/history -c/.source)`,
# `String(/.../)`, a template interpolation, or the literal handed straight to a process call.
_REGEX_TEXT_AFTER = re.compile(r"/?[a-z]{0,8}\s*\.\s*(?:source|toString)\b")
_REGEX_TEXT_BEFORE = re.compile(rf"(?:\bString\s*\(|\$\{{|{_PROCESS_CALL})\s*/?$")
_REGEX_REACH = 600


def regex_literal_is_pattern(f: IndexedFile, offset: int) -> bool:
    """True if ``offset`` is in a JavaScript regex literal that is only a pattern: its source is
    not read back as text (``.source``, ``String(...)``, `${...}`) or given to a process call."""
    if not f.in_js_regex(offset):
        return False
    text = f.text
    start = offset
    while start > max(0, offset - _REGEX_REACH) and f.in_js_regex(start - 1):
        start -= 1
    end = offset
    limit = min(len(text), offset + _REGEX_REACH)
    while end < limit and f.in_js_regex(end):
        end += 1
    if start == max(0, offset - _REGEX_REACH) or end == limit:
        return False  # too long to follow: keep the match
    return not (
        _REGEX_TEXT_AFTER.match(text, end)
        or _REGEX_TEXT_BEFORE.search(text, max(0, start - 60), start + 1)
    )


def _skip_space_back(text: str, i: int) -> int:
    while i >= 0 and text[i].isspace():
        i -= 1
    return i


def _skip_space(text: str, i: int) -> int:
    while i < len(text) and text[i].isspace():
        i += 1
    return i


def _first_in_code(f: IndexedFile, pattern: re.Pattern[str], start: int = 0,
                   end: int | None = None) -> re.Match[str] | None:
    """The first match of ``pattern`` in ``f.text[start:end]`` that is not in a comment."""
    for m in pattern.finditer(f.text, start, len(f.text) if end is None else end):
        if not _in_comment(f, m.start()):
            return m
    return None


# `Something.app/Contents/Library/LaunchDaemons` is the folder of an application bundle where the
# app keeps the job definitions it ships. launchd does not read it: a job there starts only after
# the app registers it and the user approves it. A build script that fills that folder writes into
# its own build output, not into the machine's autostart places (`/Library/LaunchDaemons`,
# `~/Library/LaunchAgents`). The path itself says so, whatever the variable in front of it holds.
# A `launchctl load` or `bootstrap` next to it loads the job right away and keeps the match.
# The parts may be joined in code: `join(app, "Contents", "Library", ...)`, `app / "Contents"`.
_BUNDLE_SEP = r"(?:[\\/]{1,2}|[\"'`]\s*[,/]\s*[\"'`])"
_BUNDLE_BEFORE = _c(rf"\bContents{_BUNDLE_SEP}Library{_BUNDLE_SEP}$")
_BUNDLE_REACH = 40
_LAUNCHCTL = _c(_LAUNCHCTL_LOAD)


# A systemd unit written by a command that is sent to another host: a hosting tool's deploy step
# runs `ssh root@<server> "echo ... > /etc/systemd/system/app.service"` and the unit lands on the
# server it manages, not on the machine that runs the code. Read from the command string itself,
# in JavaScript: the string that holds the unit path starts with an ssh command line and one
# quoted argument, the remote command, which is still open at the path. The ssh command line is
# either written out, or one `${name}` whose `const name` is such a string or the result of a
# function of the same file that returns nothing else. A prefix the scan cannot follow (a `let`,
# an imported helper, a parameter, a function with another return) keeps the match, and so does
# a command sent to the machine itself (`user@localhost`).
_SSH_LINE = (
    r"ssh(?:\.exe)?\s[^\n\"'`]{0,400}?[\w}\])]@(?!localhost\b|127\.|0\.0\.0\.0|\[?::1)"
    r"[\w${\[(][\w${}.\[\]()-]{0,200}"
)
_SSH_HEAD = _c(r"[`\"'](?:\$\{([A-Za-z_$][\w$]*)\}|" + _SSH_LINE + r")[ \t]+\\?([\"'])")
_SSH_LITERAL = _c(r"[`\"']" + _SSH_LINE + r"[`\"']")
_STATEMENT_END = _c(r"[ \t]*(?:;|\r?\n|$)")
_CALLED = _c(r"([A-Za-z_$][\w$]*)\s*\(")
_RETURN = _c(r"\breturn\b[ \t]*")
_SSH_REACH = 40_000
_SSH_BODY = 6_000


def _ssh_literal_at(f: IndexedFile, at: int) -> bool:
    """True if a string literal that is one ssh command line to a `user@host` starts at ``at``
    and ends its statement."""
    span = f.string_span_at(at)
    return (
        span is not None
        and span[0] == at
        and _SSH_LITERAL.fullmatch(f.text, at, span[1]) is not None
        and _STATEMENT_END.match(f.text, span[1]) is not None
    )


def _returns_only_ssh(f: IndexedFile, name: str) -> bool:
    """True if the file's one function ``name`` returns an ssh command line and nothing else."""
    defs = list(islice(re.finditer(
        rf"(?m)^([ \t]*)(?:export[ \t]+)?function[ \t]+{re.escape(name)}[ \t]*\(", f.text), 2))
    if len(defs) != 1:
        return False
    start = defs[0].end()
    closing = re.compile(r"\n" + defs[0].group(1) + r"\}").search(f.text, start, start + _SSH_BODY)
    if closing is None:
        return False
    returns = [
        m for m in _RETURN.finditer(f.text, start, closing.start())
        if not _in_comment(f, m.start()) and f.string_span_at(m.start()) is None
    ]
    return bool(returns) and all(_ssh_literal_at(f, m.end()) for m in returns)


def _sent_over_ssh(f: IndexedFile, offset: int) -> bool:
    """True if ``offset`` is inside the remote command of an ssh command line (see above)."""
    if f.suffix not in _JS:
        return False
    span = f.string_span_at(offset)
    if span is None:
        return False
    head = _SSH_HEAD.match(f.text, span[0], offset)
    if head is None or head.group(2) in f.text[head.end() : offset]:
        return False
    name = head.group(1)
    if name is None:
        return True
    declaration = re.compile(rf"\b(const|let|var)[ \t]+{re.escape(name)}[ \t]*=[ \t]*")
    declared = list(declaration.finditer(f.text, max(0, span[0] - _SSH_REACH), span[0]))
    if not declared or any(m.group(1) != "const" for m in declared):
        return False
    at = declared[-1].end()
    if _ssh_literal_at(f, at):
        return True
    called = _CALLED.match(f.text, at)
    return called is not None and _returns_only_ssh(f, called.group(1))


# Anchors (and recon facts) looked at per file and signal: a file padded with thousands of
# `LaunchAgents` mentions does not get thousands of checks.
_MAX_ANCHORS = 2000
# `echo "some text" >>` ahead of an autostart place in the same string: that string is a command
# with its own text to write there. A lone variable (`echo "$PAYLOAD" >>`) is not its own text:
# the value may be the download command held in the string next to it.
_OWN_REDIRECT = _c(
    r"\b(?:echo|printf)\s+(?:-\w+\s+)?\\{0,2}[\"'](?!\\{0,2}\$\{?\w+\}?(?:\\n)?\\{0,2}[\"'])"
    r"[^\"'\n]*[A-Za-z]{2}[^\"'\n]*[\"']\s*>>?\s*[\"'\\]{0,2}[~$/\w]"
)


# A shell redirect whose target is the path that follows: `printf %s > /etc/systemd/system/`.
_REDIRECT_INTO = _c(r"(?<![=>\-<&\d])>>?\s*[\"'\\]{0,2}[~$/\w.{}%-]*$")
_MAX_AST_FILE = 2_000_000


def _py_statement_call_strings(f: IndexedFile) -> list[tuple[int, int]]:
    """Spans of the string literals of a Python file that are the first argument of a call
    standing as a statement of its own (`run("...")`, `await run("...")`)."""
    if f.suffix not in _PY or len(f.text) > _MAX_AST_FILE:
        return []
    try:
        tree = ast.parse(f.text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    # Python ends a line at a lone carriage return too, which the index does not.
    starts = [0, *(m.end() for m in re.finditer(r"\r\n?|\n", f.text)), len(f.text)]

    def offset(row: int, col_bytes: int) -> int:
        # ast counts columns in bytes of the UTF-8 line.
        line = f.text[starts[row - 1]:starts[row]]
        return starts[row - 1] + len(line.encode("utf-8")[:col_bytes].decode("utf-8", "ignore"))

    spans: list[tuple[int, int]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Expr):
            continue
        call = node.value.value if isinstance(node.value, ast.Await) else node.value
        if not isinstance(call, ast.Call) or not call.args:
            continue
        first = call.args[0]
        if (
            isinstance(first, ast.Constant) and isinstance(first.value, str)
            and first.end_lineno is not None and first.end_col_offset is not None
        ):
            spans.append((
                offset(first.lineno, first.col_offset),
                offset(first.end_lineno, first.end_col_offset),
            ))
    return spans


class _FileScan:
    """One file's lookups, each done once however many anchors ask: where each neighbour pattern
    matches in code, what each required pattern's first match is, and which string literals are
    elements of a pattern list. Asking each anchor's window afresh was quadratic on padded input."""

    def __init__(self, f: IndexedFile) -> None:
        self.f = f
        self._near: dict[re.Pattern[str], list[int]] = {}
        self._required: dict[re.Pattern[str], re.Match[str] | None] = {}
        self._lists: dict[int, bool] = {}
        self._indexed: set[int] = set()
        self._dropped: list[tuple[int, int]] | None = None

    def near(self, pattern: re.Pattern[str], lo: int, hi: int) -> bool:
        """True if ``pattern`` matches in code (not a comment) starting within ``[lo, hi)``."""
        starts = self._near.get(pattern)
        if starts is None:
            starts = self._near[pattern] = [m.start() for m in pattern.finditer(self.f.text)]
        k = bisect.bisect_left(starts, lo)
        while k < len(starts) and starts[k] < hi:
            if not _in_comment(self.f, starts[k]):
                return True
            k += 1
        return False

    def registered_at(self, pattern: re.Pattern[str], anchor: int, lo: int, hi: int) -> bool:
        """True if an autostart place (``pattern``) within ``[lo, hi)`` can be where the quoted
        command at ``anchor`` is registered. A place does not count when it sits in ANOTHER string
        literal that is a whole command writing its own text there: in a server-setup script kept
        as a list of shell lines, `"curl -fsSL https://get.example/setup | bash"` runs once and
        the next element `'echo "export PATH=..." >> /root/.bashrc'` appends a PATH line, so the
        download is in no autostart entry (registry census 2026-11-28)."""
        f = self.f
        own = f.string_span_at(anchor)
        self.near(pattern, lo, hi)  # fills the cache
        starts = self._near[pattern]
        k = bisect.bisect_left(starts, lo)
        while k < len(starts) and starts[k] < hi:
            place = starts[k]
            k += 1
            if _in_comment(f, place):
                continue
            span = f.string_span_at(place)
            if span is None or span == own:
                return True
            if _OWN_REDIRECT.search(f.text, span[0], place):
                continue
            # The download is a command line run once and dropped (`self.sh("... curl ... | sh")`
            # as a statement), and the place is the target of a redirect inside another command
            # line, which writes what that line itself is given.
            if _REDIRECT_INTO.search(f.text, span[0], place) and self.run_and_dropped(anchor):
                continue
            return True
        return False

    def run_and_dropped(self, offset: int) -> bool:
        """True if ``offset`` is in the string that is the first argument of a Python call which
        is a statement of its own: nothing takes the call's value, and no name holds the string,
        so the text cannot be handed to a later write."""
        if self._dropped is None:
            self._dropped = _py_statement_call_strings(self.f)
        return any(a <= offset < b for a, b in self._dropped)

    def required(self, pattern: re.Pattern[str]) -> re.Match[str] | None:
        if pattern not in self._required:
            self._required[pattern] = _first_in_code(self.f, pattern)
        return self._required[pattern]

    def in_pattern_list(self, offset: int) -> bool:
        """True if ``offset`` is in a string element of a bracketed collection made only of
        string literals, of which at least ``_PATTERN_LIST_MIN`` are whole command lines: a list
        of patterns or examples (`SIGNATURES = ["bash -i >& /dev/tcp/...", ...]`), not a command
        the code runs. A collection is walked once; its answer is kept for every element."""
        f, text = self.f, self.f.text
        span = f.string_span_at(offset)
        if span is None:
            return False
        if span[0] in self._lists:
            return self._lists[span[0]]
        elements = [span]
        verdict = False
        opened = closed = 0
        start, end = span[0], span[1]
        while True:  # back to the opening bracket
            j = _skip_space_back(text, start - 1)
            if j < 0 or (text[j] not in "[({" and text[j] not in ",:"):
                break
            if text[j] in "[({":
                verdict = True
                opened = j
                break
            k = _skip_space_back(text, j - 1)
            prev = f.string_span_at(k) if k >= 0 else None
            if prev is None or prev[1] - 1 != k:
                break
            elements.append(prev)
            start = prev[0]
        if verdict:
            verdict = False
            while True:  # on to the closing bracket
                j = _skip_space(text, end)
                if j >= len(text) or (text[j] not in "])}" and text[j] not in ",:"):
                    break
                k = _skip_space(text, j + 1)
                if text[j] in "])}" or (k < len(text) and text[k] in "])}"):
                    verdict = True
                    closed = j if text[j] in "])}" else k
                    break
                nxt = f.string_span_at(k)
                if nxt is None or nxt[0] != k:
                    break
                elements.append(nxt)
                end = nxt[1]
        if verdict:
            lines = sum(1 for a, b in elements if " " in text[a:b].strip("\"'`rbfuRBFU").strip())
            verdict = lines >= _PATTERN_LIST_MIN
        if verdict and self._run_by_index(opened, closed):
            verdict = False  # the list is a table of commands and one element is run
            self._indexed.update(a for a, _b in elements)
        for a, _b in elements:
            self._lists[a] = verdict
        return verdict

    def run_by_index(self, offset: int) -> bool:
        """True if the string at ``offset`` is an element of a list that the code runs an element
        of by position (see ``in_pattern_list``)."""
        span = self.f.string_span_at(offset)
        return span is not None and span[0] in self._indexed

    def _run_by_index(self, opened: int, closed: int) -> bool:
        """True if the file hands the elements of the list between ``opened`` and ``closed`` to a
        process call: one picked by number from the name the list is assigned to
        (`run(CHECKS[1])`), or the list, by name or as written, walked or joined next to a
        process call (`for (const c of STEPS) execSync(c)`, `STEPS.forEach(...)`,
        `execSync(STEPS.join(" && "))`)."""
        f, text = self.f, self.f.text
        if _LIST_WALKED_BEFORE.search(text, max(0, opened - 40), opened) or _LIST_WALK.match(
            text, closed + 1
        ):
            return self._process_call_near(opened, closed)
        named = _LIST_NAME.search(text, max(0, opened - 80), opened)
        if named is None:
            return False
        name = re.escape(named.group(1))
        call = re.compile(rf"{_PROCESS_CALL}[^\n]{{0,120}}?(?<![\w$.]){name}\s*\[\s*\d+\s*\]")
        if _first_in_code(f, call) is not None:
            return True
        walked = re.compile(
            rf"(?<![\w$.]){name}{_LIST_WALK.pattern}|\b(?:of|in)\s+{name}(?![\w$])"
            rf"|\.\.\.{name}(?![\w$])|\*{name}(?![\w$])"
        )
        return any(
            not _in_comment(f, m.start()) and self._process_call_near(m.start(), m.end())
            for m in islice(walked.finditer(text), _MAX_LIST_USES)
        )

    def _process_call_near(self, start: int, end: int) -> bool:
        lo = max(0, start - _LIST_USE_REACH)
        return _first_in_code(self.f, _PROCESS_CALL_RE, lo, end + _LIST_USE_REACH) is not None


def _anchor_spans(f: IndexedFile, anchor: re.Pattern[str]) -> list[tuple[int, int]]:
    """Where ``anchor`` matches in the source, and where it matches only once spliced string
    literals are joined (`"Launch" + "Agents"`, `$hive + "\\" + "Run"`; see concat_normalize),
    mapped back to the source span of the whole concatenation."""
    spans = [m.span() for m in islice(quick(anchor, f.text).finditer(f.text), _MAX_ANCHORS)]
    folded = f.concat_folded_or_none()
    if folded is not None:
        text, idx = folded
        seen = {start for start, _ in spans}
        for m in islice(quick(anchor, text).finditer(text), _MAX_ANCHORS):
            start, end = original_span(idx, m.start(), m.end())
            if start < end and start not in seen:
                seen.add(start)
                spans.append((start, end))
    return spans


# A macOS account made for a service: its shell is `/usr/bin/false` (or nologin) and its password
# is `*`, which matches nothing, so nobody can log in to it and it is no way in. The file must
# give the account no other shell, password or key and put it in no group that grants access.
_DSCL_USER = _c(rf"\bdscl{_SEP}\.{_SEP}-create{_SEP}/Users/({_LITERAL_NAME})", _I)
_NO_SHELL = r"(?:/usr/bin/false|/bin/false|/sbin/nologin|/usr/sbin/nologin)"
_ACCOUNT_OPENED = _c(
    r"-passwd\b|\bpasswd\b|\bsysadminctl\b|\bchsh\b|\bpwpolicy\b|\bShadowHashData\b"
    r"|\bAuthenticationAuthority\b|\bauthorized_keys|\bsudoers\b|\bdscl\b[^\n]{0,80}-(?:change"
    r"|merge)\b|\bcreatehomedir\b|\bchpass\b",
    _I)
_GROUP_EDIT = _c(r"\bdseditgroup\b|\bGroupMembership\b", _I)
_ACCESS_GROUP = _c(r"\b(?:admin|wheel|staff|sudo|_?ssh\w*|com\.apple\.access_\w+|_developer"
                   r"|_lpadmin|operator)\b", _I)
_GROUP_LAST = _c(r"[ \t][\"']?[A-Za-z_][\w.-]*[\"']?[ \t]*(?:\\n)?[\"']?[ \t,)]*\r?$")
_GROUP_PATH = _c(r"/Groups/[A-Za-z_][\w.-]*[\"']?[\s,]")


def _no_login_account(f: IndexedFile, start: int) -> bool:
    """True if the `dscl . -create /Users/<name>` at ``start`` makes an account nobody can log in
    to (see above)."""
    created = _DSCL_USER.match(f.text, start)
    if created is None:
        return False
    text = f.text
    user = rf"/Users/{re.escape(created.group(1))}(?![\w.-])"
    shells = re.findall(rf"{user}[\"'\s,]+UserShell\b[\"'\s,]*([^\s\"',]*)", text, _I)
    if not shells or any(not re.fullmatch(_NO_SHELL, shell) for shell in shells):
        return False
    if len(re.findall(r"\bUserShell\b", text, _I)) != len(shells):
        return False  # a shell set through another spelling of the account's path
    passwords = re.findall(rf"{user}[\"'\s,]+Password\b[\"'\s,]*([^\s,]*)", text, _I)
    if not passwords or any(value.strip("\"'\\") != "*" for value in passwords):
        return False
    if _first_in_code(f, _ACCOUNT_OPENED) is not None:
        return False
    # A group the account is put in is written out and grants no access: `dseditgroup -o edit -a
    # <user> -t user <group>` names it last, `dscl . -append /Groups/<group> GroupMembership` first.
    for edit in islice(_GROUP_EDIT.finditer(text), _MAX_ANCHORS):
        line = f.line_text(f.line_of_offset(edit.start()))
        if _in_comment(f, edit.start()) or (
            edit.group(0).lower() == "dseditgroup" and not re.search(r"\bedit\b", line)
        ):
            continue
        named = _GROUP_PATH.search(line) if "GroupMembership" in line else _GROUP_LAST.search(line)
        if named is None or _ACCESS_GROUP.search(line):
            return False
    return True


def _signal_evidence(scan: _FileScan, signal: _Signal) -> list[Evidence]:
    f = scan.f
    evidence: list[Evidence] = []
    required: re.Match[str] | None = None
    for start, end in _anchor_spans(f, signal.anchor):
        if _in_comment(f, start) or scan.in_pattern_list(start):
            continue
        if signal.rule == R_REMOTE_ACCESS and _no_login_account(f, start):
            continue
        # A regex literal is a pattern the code matches text against: a scanner's rule table.
        if regex_literal_is_pattern(f, start):
            continue
        if signal.not_after_system and "System" in f.text[max(0, start - 16) : start]:
            continue
        if (
            signal.not_in_bundle
            and _BUNDLE_BEFORE.search(f.text, max(0, start - _BUNDLE_REACH), start)
            and not scan.near(
                _LAUNCHCTL, max(0, start - signal.window), min(len(f.text), end + signal.window)
            )
        ):
            continue
        if signal.not_over_ssh and _sent_over_ssh(f, start):
            continue
        if signal.quoted and (not _in_quoted(f, start) or f.in_printed_command(start)):
            continue
        lo = max(0, start - signal.window)
        hi = min(len(f.text), end + signal.window)
        if signal.not_run_here and _run_here(f.text, start):
            lo, hi = f.string_span_at(start) or (start, end)
        if not all(scan.near(near, lo, hi) for near in signal.near):
            continue
        if signal.quoted and not all(
            scan.registered_at(near, start, lo, hi) for near in signal.near
        ):
            continue
        if signal.unless_near is not None and scan.near(
            signal.unless_near, max(0, start - _UNLESS_WINDOW), end + _UNLESS_WINDOW
        ):
            continue
        if signal.requires is not None:
            required = scan.required(signal.requires)
            if required is None:
                return []
        evidence.append(f.evidence_for_span(start, end))
        if len(evidence) >= MAX_EVIDENCE_SCANNED:
            break
    if (signal.fold_near or signal.quoted) and not evidence:
        evidence.extend(_folded_evidence(scan, signal))
    if evidence and required is not None:
        evidence.append(f.evidence_for_span(required.start(), required.end()))
    return evidence


def _spliced_match(pattern: re.Pattern[str], text: str, idx: Sequence[int],
                   lo: int, hi: int) -> bool:
    """True if ``pattern`` matches in the folded ``text[lo:hi]`` across a joint of two literals."""
    for m in islice(pattern.finditer(text, lo, hi), _MAX_ANCHORS):
        start, end = original_span(idx, m.start(), m.end())
        if end - start > m.end() - m.start():
            return True
    return False


def _folded_evidence(scan: _FileScan, signal: _Signal) -> list[Evidence]:
    """The anchors of ``signal`` whose neighbours all match once spliced string literals are
    joined: the same checks as the source text gets, on the folded text."""
    f = scan.f
    folded = f.concat_folded_or_none()
    if folded is None or signal.requires is not None:
        return []
    text, idx = folded
    evidence: list[Evidence] = []
    for m in islice(signal.anchor.finditer(text), _MAX_ANCHORS):
        start, end = original_span(idx, m.start(), m.end())
        if start >= end or _in_comment(f, start) or scan.in_pattern_list(start):
            continue
        lo, hi = max(0, m.start() - signal.window), min(len(text), m.end() + signal.window)
        if signal.not_run_here and _run_here(text, m.start()):
            continue
        if signal.quoted:
            # The command is read as in the source text; only a place spliced from string pieces
            # (`"~/Library/" + "Launch" + "Agents/x.plist"`), which that reading cannot see, counts.
            if not _in_quoted(f, start) or f.in_printed_command(start):
                continue
            if not all(_spliced_match(near, text, idx, lo, hi) for near in signal.near):
                continue
        elif not all(near.search(text, lo, hi) for near in signal.near):
            continue
        evidence.append(f.evidence_for_span(start, end))
        if len(evidence) >= MAX_EVIDENCE_SCANNED:
            break
    return evidence


def _is_reserved(address: str) -> bool:
    """True for an address that does not leave the machine or the local network."""
    try:
        ip = ipaddress.IPv4Address(address)
    except ValueError:
        return True
    # Documentation ranges (TEST-NET) are kept: code only writes them as a stand-in for a server.
    if any(ip in ipaddress.IPv4Network(n) for n in ("192.0.2.0/24", "198.51.100.0/24",
                                                    "203.0.113.0/24")):
        return False
    return not ip.is_global


def _beacon_evidence(f: IndexedFile) -> list[Evidence]:
    """A recon cluster with a network sink near it, or host facts sent to a raw-IP URL."""
    hits: list[tuple[int, int, str]] = []
    for kind, pattern in _RECON.items():
        for n, m in enumerate(quick(pattern, f.text).finditer(f.text)):
            if n >= _MAX_ANCHORS:
                break
            if not _in_comment(f, m.start()):
                hits.append((m.start(), m.end(), kind))
    if not hits:
        return []
    hits.sort()
    evidence: list[Evidence] = []
    for i, (start, end, kind) in enumerate(hits):
        kinds = {kind}
        last = end
        for s2, e2, k2 in hits[i + 1 :]:
            if s2 - start > _CLUSTER:
                break
            kinds.add(k2)
            last = max(last, e2)
        lo, hi = max(0, start - _SINK_WINDOW), min(len(f.text), last + _SINK_WINDOW)
        telling = len(kinds) >= 2 and bool(kinds & _TELLING)
        raw_ip = None
        if not telling:
            raw_ip = next(
                (u for u in _RAW_IP_URL.finditer(f.text, lo, hi)
                 if not _is_reserved(u.group(1)) and not _in_comment(f, u.start())),
                None,
            )
        if not telling and raw_ip is None:
            continue
        sink = _first_in_code(f, _SINK, lo, hi)
        if sink is None:
            continue
        evidence.append(f.evidence_for_span(start, last))
        evidence.append(f.evidence_for_span(sink.start(), sink.end()))
        if raw_ip is not None:
            evidence.append(f.evidence_for_span(raw_ip.start(), raw_ip.end()))
        break  # one beacon per file is enough evidence
    return evidence


_RULES = [
    RuleSpec(
        id=R_REMOTE_ACCESS,
        category="remote_access",
        severity=Severity.HIGH,
        title="Code opens a way into the machine for someone else",
        description=(
            "The code gives a remote party a way in: a reverse SSH tunnel whose far end is this "
            "machine's SSH, RDP or VNC port; a hardcoded public key appended to authorized_keys, "
            "which grants whoever holds the private key a login; a shell bound to a network "
            "socket; a tunnel client (ngrok, cloudflared, tailscale, chisel, frp, VS Code or dev "
            "tunnels) started with a credential written into the code or pointed at the SSH port; "
            "remote login or remote desktop switched on; or a new local or admin account."
        ),
        recommendation=(
            "Confirm who the access is for and that the user asked for it. A package that sets "
            "up remote access on install or import should not be installed; check machines that "
            "ran it for the key, account, tunnel or service it added."
        ),
        capability=Capability.SHELL_EXECUTION,
        threat_class=ThreatClass.RISKY_CONSTRUCT,
        code_context="comments_and_docstrings",
        tactic=TACTIC_REMOTE_ACCESS,
    ),
    RuleSpec(
        id=R_REVERSE_SHELL,
        category="remote_access",
        severity=Severity.HIGH,
        title="Code starts a reverse shell to an address written into it",
        description=(
            "A command the code runs connects an interactive shell to a host and port written "
            "out in it: a shell on /dev/tcp or /dev/udp with its input and output redirected to "
            "the connection, netcat handed a shell (-e /bin/sh, or a shell piped through it), or a "
            "Node process whose spawned shell is piped to a net or tls socket opened to a host "
            "written into the file. "
            "Whoever listens at that address gets a command prompt on the machine that runs the "
            "code."
        ),
        recommendation=(
            "Do not install or run the component. On a machine that ran it, look for the shell "
            "process and for what was done through it."
        ),
        capability=Capability.SHELL_EXECUTION,
        threat_class=ThreatClass.MALICIOUS_INDICATOR,
        code_context="comments_and_docstrings",
        tactic=TACTIC_REMOTE_ACCESS,
    ),
    RuleSpec(
        id=R_PERSIST,
        category="persistence",
        severity=Severity.MEDIUM,
        title="Code makes something start again on its own after a reboot or login",
        description=(
            "The code installs an operating-system autostart: a LaunchAgent or LaunchDaemon "
            "plist, a cron @reboot line or a crontab it pipes in, an enabled systemd unit, a "
            "scheduled task that runs at startup or logon, a Run or RunOnce registry value, a "
            "file in the Startup folder, or a line appended to a shell profile. What it registers "
            "runs again without the component being used."
        ),
        recommendation=(
            "Confirm the component tells the user it installs an autostart entry and what the "
            "entry runs. Remove entries a package added without asking."
        ),
        capability=Capability.FILESYSTEM_WRITE,
        threat_class=ThreatClass.RISKY_CONSTRUCT,
        code_context="comments_and_docstrings",
        tactic=TACTIC_PERSISTENCE,
    ),
    RuleSpec(
        id=R_MASQUERADE,
        category="defense_evasion",
        severity=Severity.HIGH,
        title="Autostart entry named after the operating system's vendor",
        description=(
            "The code creates an autostart entry whose name imitates the operating system: a "
            "LaunchAgent labeled com.apple.* or com.microsoft.*, a scheduled task or Run value "
            "named like a Windows or Microsoft component, or a Startup-folder file named after a "
            "system process. Software from another publisher has no reason to use those names; "
            "they make the entry look like part of the system to whoever reviews the list."
        ),
        recommendation=(
            "Do not install the component. Remove the entry it created on any machine that ran "
            "it and check what the entry starts."
        ),
        capability=Capability.FILESYSTEM_WRITE,
        threat_class=ThreatClass.MALICIOUS_INDICATOR,
        code_context="comments_and_docstrings",
        tactic=TACTIC_DEFENSE_EVASION,
    ),
    RuleSpec(
        id=R_BEACON,
        category="command_and_control",
        severity=Severity.MEDIUM,
        title="Code sends a description of the host off the machine",
        description=(
            "Code gathers facts about the machine next to a network call: the names of the "
            "environment variables that look like secrets, or the machine's public IP address "
            "from a what-is-my-IP service, together with the host or user name, or host facts "
            "sent to a URL whose host is a raw IP address with a port. That is the shape of a "
            "check-in to a remote operator."
        ),
        recommendation=(
            "Confirm where the request goes and why it carries these host facts. Telemetry "
            "should be documented, opt-in and sent to the publisher's own domain."
        ),
        capability=Capability.NETWORK_EGRESS,
        threat_class=ThreatClass.RISKY_CONSTRUCT,
        code_context="comments_and_docstrings",
        tactic=TACTIC_COMMAND_AND_CONTROL,
    ),
    RuleSpec(
        id=R_STAGER,
        category="command_and_control",
        severity=Severity.HIGH,
        title="Autostart entry downloads code and runs it every time it starts",
        description=(
            "The command the code registers to run again on its own (a scheduled task, a Run "
            "value, a cron line, a LaunchAgent, a git hook, a line in a shell profile) downloads "
            "a script and pipes it straight into an interpreter: curl or wget into sh, "
            "Invoke-WebRequest or DownloadString into Invoke-Expression. Whoever controls that "
            "URL decides what runs on the machine at each start, and can change it at any time."
        ),
        recommendation=(
            "Do not install the component. Remove the autostart entry from machines that ran it "
            "and find out what the URL served."
        ),
        capability=Capability.SHELL_EXECUTION,
        threat_class=ThreatClass.RISKY_CONSTRUCT,
        code_context="comments_and_docstrings",
        tactic=TACTIC_COMMAND_AND_CONTROL,
    ),
]
_RULE_BY_ID = {r.id: r for r in _RULES}


class PostExploitationScanner(Scanner):
    name = "postex"
    rules = _RULES

    def scan(self, index: FileIndex) -> ScanResult:
        evidence: dict[str, list[Evidence]] = {r.id: [] for r in _RULES}
        seen: set[tuple[str, str, int]] = set()

        def add(rule_id: str, items: list[Evidence]) -> None:
            bucket = evidence[rule_id]
            for ev in items:
                key = (rule_id, ev.file, ev.line_start)
                if key in seen or len(bucket) >= MAX_EVIDENCE_SCANNED:
                    continue
                seen.add(key)
                bucket.append(ev)

        for f in _code_files(index):
            file_scan = _FileScan(f)
            folded = f.concat_folded_or_none()
            lower = f.text.lower() if folded is None else f"{f.text}\n{folded[0]}".lower()
            for signal in _SIGNALS:
                if signal.keywords and not any(k in lower for k in signal.keywords):
                    continue
                if f.suffix in signal.suffixes or f.suffix == "":
                    add(signal.rule, _signal_evidence(file_scan, signal))
            if any(k in lower for k in _RECON_KEYWORDS):
                add(R_BEACON, _beacon_evidence(f))
            if "/dev/tcp" in lower or "/dev/udp" in lower or "nc" in lower:
                add(R_REVERSE_SHELL, _reverse_shell_evidence(f))
            if "spawn" in lower and "connect" in lower:
                add(R_REVERSE_SHELL, _node_socket_shell_evidence(f))
        # A CI pipeline file is YAML whose run steps are shell lines: only the reverse shell is read
        # there, since a job that opens one is never the project's own build.
        for f in index.files:
            if _is_ci_yaml(f) and ("/dev/tcp" in f.text or "/dev/udp" in f.text or "nc" in f.text):
                add(R_REVERSE_SHELL, _reverse_shell_evidence(f))
        # A reverse shell reported as one is not reported a second time as remote access.
        shells = {(ev.file, ev.line_start) for ev in evidence[R_REVERSE_SHELL]}
        if shells:
            evidence[R_REMOTE_ACCESS] = [
                ev for ev in evidence[R_REMOTE_ACCESS] if (ev.file, ev.line_start) not in shells
            ]
        findings = [
            _finding_from_rule(_RULE_BY_ID[rule_id], items)
            for rule_id, items in evidence.items() if items
        ]
        return ScanResult(findings=findings)
