"""Shell-script detection (.sh / .bash / .zsh and shebang scripts, composite-action steps).

Shell install/bootstrap scripts are a common dropper surface that the language scanners
(Python AST, Node regex) miss: a decode-and-execute idiom (``… base64 -d | bash``) or a
remote pipe-to-shell (``curl … | sh``). Detection is regex over shell files, selected by
suffix or by a shell shebang on the first line, and over the ``run:`` steps of a composite
GitHub Action (``action.yml``), which execute on the runner of whoever uses the action.
"""

from __future__ import annotations

import re
import string
from bisect import bisect_left
from functools import lru_cache
from itertools import islice

from skilltotal.file_index import FileIndex, IndexedFile
from skilltotal.models import Capability, Severity, ThreatClass
from skilltotal.scanners.base import (
    MAX_EVIDENCE_SCANNED,
    RuleSpec,
    Scanner,
    ScanResult,
    _finding_from_rule,
    alternation,
)

SHELL_SUFFIXES = (".sh", ".bash", ".zsh")
_SHEBANG_RE = re.compile(r"^#!.*\b(?:bash|zsh|sh|dash|ksh)\b")
# A shell that the decoded/fetched payload is piped or fed into.
_TO_SHELL = r"\|\s*(?:sudo\s+)?\b(?:bash|zsh|sh)\b"

# Fetch-and-run or decode-and-run, in a shell command or in the source of a script (shared by
# the agent-configuration, npm lifecycle-script and shell-call checks): a download
# piped into a shell (or into an interpreter reading its program from stdin), a download run through
# `sh -c "$(...)"`, `eval "$(...)"` or a process substitution, PowerShell's download-then-iex in
# either order, an encoded PowerShell command, and the same in JavaScript or Python.
# The gaps between the parts are bounded: an unbounded `[^\n]*` after each `curl` of a crafted
# line rescanned the rest of the line from every one of them (quadratic).
_FETCH = r"(?:curl|wget)\b"
_GAP = r"[^\n]{0,1000}?"
# The shell forms of fetch-and-run: a download piped into a shell or into an interpreter reading
# its program from stdin, run through `sh -c "$(...)"` or `eval "$(...)"`, or handed to a shell as
# a process substitution. In a shell file these are ST-SHELL-PIPE-EXEC.
# The piped forms share one walk from the download to its first `|` (two alternatives that each
# start at `curl` walked a crafted line twice): right after it a shell, or an interpreter with no
# program of its own, or a shell further down the pipeline.
_FETCH_EXEC_SH = (
    rf"{_FETCH}[^\n|]{{0,1000}}\|(?:\s*(?:sudo\s+)?(?:(?:ba|z|da|k)?sh\b"
    r"|(?:python[0-9.]*|node|perl|ruby)(?:\s+-)?\s*(?=$|[;&|)\n\"']))"
    rf"|{_GAP}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b)"
    rf"|\b(?:ba|z|da|k)?sh\s+-c\s+[\"']?\$\(\s*{_FETCH}"
    rf"|\beval\s+[\"']?\$\(\s*{_FETCH}"
    rf"|(?:\bsource|(?<![\w.])\.|\b(?:ba|z|da|k)?sh)\s+<\(\s*{_FETCH}"
)
# Inline code handed to an interpreter (`python3 -c "..."`, `node -e "..."`) that runs what it
# downloads: Python `exec(...)` / `eval(...)` around a fetch, whatever the module is imported as
# (`import urllib.request as u;exec(u.urlopen(...).read())`, `exec(requests.get(...).text)`), and
# JavaScript that evaluates a response (`eval(await fetch(...))`, `fetch(u).then(r=>r.text())
# .then(eval)`). Bounded gaps, as everywhere in this pattern.
_FETCH_EXEC_INLINE = (
    r"\beval\s*\(\s*(?:await\s+)?(?:\(\s*)?(?:await\s+)?fetch\s*\("
    r"|\bfetch\s*\([^\n]{0,400}?\.then\s*\(\s*(?:eval\s*\)"
    r"|\(?\s*[\w$]{1,40}\s*\)?\s*=>\s*(?:eval|(?:new\s+)?Function)\s*\()"
    r"|\b(?:exec|eval)\s*\([^\n]{0,200}?(?:\burlopen|\burlretrieve|\brequests\s*\.\s*get"
    r"|\bhttpx\s*\.\s*get)\s*\("
)
REMOTE_EXEC = re.compile(
    rf"{_FETCH_EXEC_SH}"
    rf"|base64\s+(?:-d|-D|--decode)\b{_GAP}\|\s*(?:ba|z)?sh\b"
    rf"|\b(?:iex|Invoke-Expression)\b{_GAP}\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|"
    r"DownloadString)\b"
    r"|\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]{0,1000}\|\s*(?:iex|Invoke-Expression)\b"
    rf"|\bpowershell(?:\.exe)?\b{_GAP}\s-(?:e|enc|encodedcommand)\s"
    rf"|{_FETCH_EXEC_INLINE}",
    re.IGNORECASE,
)

# Decode data, then run it in a shell (also read in npm lifecycle scripts).
# Bounded gaps: an unbounded `[^\n]*` rescanned the rest of a crafted line from every `eval` or
# `base64 -d` on it (quadratic). `base64(?<!\wbase64)` is `\bbase64` written so that the gap is
# followed by a literal, which the regex engine skips ahead to instead of trying every position.
# The decoders a dropper uses: base64, base32, `xxd -r` (hex back to bytes) and `openssl ... -d`.
_DECODER = (
    r"(?:base(?:64|32)\s+(?:-d|-D|--decode)\b|xxd\s+-r\b"
    r"|openssl\s+(?:enc|base64)\b[^\n|;&]{0,200}?\s-d\b)"
)
# What runs text: a shell, or an interpreter given the text as its program.
_RUNNER = r"(?:(?:ba|z|da|k)?sh|python[0-9.]*|node|perl|ruby)"
DECODE_EXEC_SH = alternation(
    rf"base64\s+(?:-d|-D|--decode)\b[^\n]{{0,1000}}{_TO_SHELL}",
    r"\beval\b[^\n]{0,1000}base64(?<!\wbase64)\s+(?:-d|-D|--decode)\b",
    # The other decoders piped into a shell, in the same pipeline.
    rf"(?:base32\s+(?:-d|-D|--decode)\b|xxd\s+-r\b|openssl\s+(?:enc|base64)\b[^\n|;&]{{0,200}}?"
    rf"\s-d\b)[^\n;&]{{0,1000}}{_TO_SHELL}",
    r"\beval\b[^\n]{0,1000}base32(?<!\wbase32)\s+(?:-d|-D|--decode)\b",
    r"\beval\b[^\n]{0,1000}xxd(?<!\wxxd)\s+-r\b",
    # A string written backwards and turned round on its way into a shell: `echo '...' | rev | sh`.
    rf"\|\s*rev\s*{_TO_SHELL}",
    # Decoded text handed to a shell or an interpreter as its program without a pipe: a process
    # substitution (`bash <(... | base64 -d)`, `source <(base64 -d <<< ...)`), a here-string
    # (`bash <<< "$(... | base64 -d)"`) or a command substitution (`python3 -c "$(... | base64
    # -d)"`). The decode must sit inside the substitution, so the gap stops at its end.
    rf"(?:\bsource|(?<![\w./-])\.|\b{_RUNNER})\s+(?:-[A-Za-z]{{1,4}}\s+)?"
    rf"(?:<\(|<<<\s*[\"']?\$\(|[\"']?(?:\$\(|`))[^\n)`]{{0,600}}?{_DECODER}",
)

# `decoded=$(... | base64 -d)` and, later, `bash -c "$decoded"` / `eval "$decoded"` / `echo
# "$decoded" | sh`; or the decoded text written to a file that a later command starts (`... |
# base64 -d > /tmp/p.sh; sh /tmp/p.sh`). The same decode-and-run with one step in between.
_DECODE_INTO_VAR = re.compile(
    r"(?:^|[;&\n])[ \t]*(?:export[ \t]+|local[ \t]+|readonly[ \t]+)?([A-Za-z_]\w{0,60})="
    rf"[\"']?(?:\$\(|`)[^\n)`]{{0,600}}?{_DECODER}"
)
_DECODE_INTO_FILE = re.compile(
    rf"{_DECODER}[^\n|;&>]{{0,200}}(?<![0-9&])>\s*[\"']?([^\s\"';&|>]{{1,200}})"
)
_NOT_A_FILE = frozenset({"-", "/dev/null", "/dev/stdout", "/dev/stderr", "nul"})
_RUN_REACH = 2000


# A command that runs the text held in a shell variable (the variable's name is the one group
# that matched): `eval "$v"`, `bash -c "$v"`, `bash <<< "$v"`, `echo "$v" | sh`. One pattern for
# every variable, so a script with many assignments is read once.
_VAR = r"[\"']?\$\{?([A-Za-z_]\w{0,60})\}?(?![\w])"
_RUNS_VARIABLE = re.compile(
    rf"\beval\s+{_VAR}"
    rf"|\b{_RUNNER}\s+-[A-Za-z]{{1,4}}\s+{_VAR}"
    rf"|\b{_RUNNER}\s*<<<\s*{_VAR}"
    rf"|\b(?:echo|printf)\s+{_VAR}[\"']?\s*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b"
)
# Files followed from the line that writes them to the line that starts them, per script.
_MAX_FOLLOWED_FILES = 200


def _runs_file(target: str) -> re.Pattern[str]:
    """A later command that starts the file ``target``: through an interpreter (``sh i.sh``,
    ``node x.js``, ``. ./env``) or as a command itself (``/tmp/p``, ``./p``)."""
    name = re.escape(target.removeprefix("./"))
    # The interpreter is a command word of its own: the `sh` that ends `./verify.sh ca.pem` is
    # part of a file name, and that command hands the file to a script as data. `.` is the shell's
    # `source` only where a command starts: in `jq . "$TMP"` it is jq's filter (registry diff
    # 2026-11-22, compuute-scan-api).
    return re.compile(
        r"(?:(?<![\w.-])(?P<interp>(?:ba|z|da|k)?sh|node|python[0-9.]*|perl|ruby|source)"
        r"|(?:^|(?<=[;&|(\n])|(?<=\bthen)|(?<=\bdo)|(?<=\belse))[ \t]*\.)"
        rf"(?P<flags>\s+(?:-[\w-]+\s+){{0,3}})[\"']?(?:\./)?{name}(?=$|[\s\"';&|)])"
        rf"|(?:^|[;&|(\n])\s*[\"']?(?P<cmd>(?:\./)?{name})(?=$|[\s\"';&|)])",
        re.MULTILINE,
    )


_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh"})
# Options that only read the file: a shell's syntax check (`bash -n`, `-o noexec` is not a single
# word and stays counted) and node's `--check`. wisp-mcp's installer checks the script it
# downloaded with `bash -n` and installs it; nothing runs it (registry diff 2026-11-22).
_SHELL_NO_EXEC = re.compile(r"(?:^|\s)(?:-[a-zA-Z]*n[a-zA-Z]*|--noexec)(?=\s|$)")
_NODE_NO_EXEC = re.compile(r"(?:^|\s)(?:-c|--check)(?=\s|$)")


def _started(text: str, target: str, after: int) -> re.Match[str] | None:
    """The first command after offset ``after`` (within reach) that starts the file ``target``.
    A bare word is looked up on PATH, not in the folder the file was saved to, so it is not it.
    A syntax check (``bash -n f``, ``node --check f``) reads the file and runs nothing."""
    for started in _runs_file(target).finditer(text, after, after + _RUN_REACH):
        as_command = started.group("cmd")
        if as_command is not None and "/" not in as_command:
            continue
        interp, flags = started.group("interp"), started.group("flags") or ""
        if interp in _SHELLS and _SHELL_NO_EXEC.search(flags):
            continue
        if interp == "node" and _NODE_NO_EXEC.search(flags):
            continue
        return started
    return None


def decode_then_run_spans(text: str) -> list[tuple[int, int]]:
    """Spans from data decoded into a shell variable or a file to the later command that runs
    that variable or starts that file. Decoded data that is only parsed, checked or kept
    (``... | base64 -d | python3 -m json.tool``, ``base64 -d cert.b64 > cert.pem``) is not run."""
    spans: list[tuple[int, int]] = []
    decoded = list(_DECODE_INTO_VAR.finditer(text))
    if decoded:
        runs: dict[str, tuple[list[int], list[int]]] = {}
        for run in _RUNS_VARIABLE.finditer(text):
            starts, ends = runs.setdefault(next(g for g in run.groups() if g), ([], []))
            starts.append(run.start())
            ends.append(run.end())
        for m in decoded:
            starts, ends = runs.get(m.group(1), ((), ()))
            k = bisect_left(starts, m.end())
            if k < len(starts) and starts[k] <= m.end() + _RUN_REACH:
                spans.append((m.start(1), ends[k]))
    for k, m in enumerate(_DECODE_INTO_FILE.finditer(text)):
        target = m.group(1)
        if k >= _MAX_FOLLOWED_FILES:
            break
        if target in _NOT_A_FILE or target.startswith("$("):
            continue
        started = _started(text, target, m.end())
        if started is not None:
            spans.append((m.start(), started.end()))
    return spans


# `curl -o /tmp/p URL && /tmp/p`, `wget URL; sh i.sh`: a download saved to a file that a later
# part of the same script starts. The saved name is read from the option that sets it, or is the
# last part of the address when the tool keeps the remote name.
_FETCH_COMMAND = re.compile(r"\b(curl|wget)\b([^\n;&|]{0,800})", re.IGNORECASE)
_CURL_OUTPUT = re.compile(r"(?<!\S)(?:-[A-Za-z]*o|--output)[=\s]\s*[\"']?([^\s\"';&|]{1,200})")
_CURL_REMOTE_NAME = re.compile(r"(?<!\S)(?:-[A-Za-z]*O\b|--remote-name\b)")
_WGET_OUTPUT = re.compile(
    r"(?<!\S)(?:-[A-Za-z]*O|--output-document)[=\s]?\s*[\"']?([^\s\"';&|]{1,200})"
)
_REDIRECT_OUTPUT = re.compile(r"(?<![0-9&])>\s*[\"']?([^\s\"';&|>]{1,200})")
_URL_LAST_PART = re.compile(r"https?://[^\s\"'?#]{1,400}/([\w.+-]{1,120})(?=$|[\s\"'?#])")
# A prebuilt binary taken from a project's GitHub release into the package's own folder and then
# started is how native-tool wrappers install; the same download saved to a temp folder is not.
_RELEASE_ASSET_URL = re.compile(
    r"https://(?:github\.com/[\w.-]+/[\w.-]+/releases/download/"
    r"|api\.github\.com/repos/[\w.-]+/[\w.-]+/releases/assets/)",
    re.IGNORECASE,
)
_TEMP_TARGET = re.compile(r"^(?:/tmp/|/var/tmp/|/dev/shm/|~|/|\$|\.\./)|(?:^|/)\.[^./]")


def _saved_download(tool: str, arguments: str) -> str | None:
    """The file a ``curl``/``wget`` command saves its download to, or None when it prints it."""
    if tool.lower() == "curl":
        named = _CURL_OUTPUT.search(arguments) or _REDIRECT_OUTPUT.search(arguments)
        if named is None and not _CURL_REMOTE_NAME.search(arguments):
            return None
    else:
        named = _WGET_OUTPUT.search(arguments) or _REDIRECT_OUTPUT.search(arguments)
    if named is not None:
        target = named.group(1)
        return None if target in _NOT_A_FILE else target
    last = _URL_LAST_PART.search(arguments)
    return last.group(1) if last else None


def download_then_run_spans(text: str) -> list[tuple[int, int]]:
    """Spans from a download saved to a file to the later command that starts that file: through
    an interpreter (``sh i.sh``, ``node x.js``, ``. ./env``) or as a command itself (``/tmp/p``,
    ``./p``). A download that is only unpacked, moved or checked is not run, and a GitHub release
    asset saved inside the package is left to the install-hook capability finding."""
    spans: list[tuple[int, int]] = []
    printed: list[tuple[int, int]] | None = None
    for fetch in _FETCH_COMMAND.finditer(text):
        target = _saved_download(fetch.group(1), fetch.group(2))
        if target is None:
            continue
        if _RELEASE_ASSET_URL.search(fetch.group(2)) and not _TEMP_TARGET.search(target):
            continue
        started = _started(text, target, fetch.end())
        if started is None:
            continue
        if printed is None:
            printed = _printed_heredoc_spans(text)
        if any(start <= fetch.start() < end for start, end in printed):
            continue
        spans.append((fetch.start(), started.end()))
    return spans


# `cat <<EOF` with nothing after it but an optional `>&2`: the body is shown to the reader (a
# usage text), not run. A here-document piped on, written to a file or fed to a shell is not this.
_PRINTED_HEREDOC = re.compile(
    r"^[ \t]*cat[ \t]*(?:1?>&2[ \t]*)?<<-?[ \t]*([\"']?)(\w{1,40})\1[ \t]*(?:1?>&2[ \t]*)?\r?$",
    re.MULTILINE,
)
_MAX_PRINTED_HEREDOCS = 200


def _printed_heredoc_spans(text: str) -> list[tuple[int, int]]:
    """Bodies of here-documents that are only printed (``cat <<EOF ... EOF``)."""
    spans: list[tuple[int, int]] = []
    at = 0
    for _ in range(_MAX_PRINTED_HEREDOCS):
        opened = _PRINTED_HEREDOC.search(text, at)
        if opened is None:
            break
        closing = re.compile(rf"^[ \t]*{re.escape(opened.group(2))}[ \t]*\r?$", re.MULTILINE)
        closed = closing.search(text, opened.end())
        if closed is None:
            break
        spans.append((opened.end(), closed.start()))
        at = closed.end()
    return spans

R_DECODE_EXEC_SH = "ST-OBF-DECODE-EXEC-SH"
R_PIPE_EXEC = "ST-SHELL-PIPE-EXEC"
R_HIDDEN_COMMAND = "ST-SHELL-HIDDEN-COMMAND"

# A command word spelled so that it is not in the script's text. Each form below stands where the
# shell reads a command name (the start of a line, after `|`, `;`, `&`, `(`, `$(`, `then`, `do`,
# `sudo`), which is what separates it from the honest uses of the same syntax in an argument:
# `printf $'\x1b[0m'`, `cp file{,.bak}`, `IFS=$'\n'`, `"$a${IFS}$b"`.
_CMD_POS = r"(?:^|[|;&(`]|\bthen\b|\bdo\b|\bsudo\b)[ \t]*"
# Programs a setup script fetches with, runs text with or opens a connection with.
_HIDDEN_WORDS = (
    "curl", "wget", "bash", "sh", "zsh", "dash", "ksh", "nc", "ncat", "netcat", "socat",
    "python", "python3", "perl", "ruby", "node", "eval", "base64", "openssl", "ssh", "scp",
    "pwsh", "powershell", "chmod",
)
_HIDDEN_COMMAND = re.compile(
    # `$'\x63\x75\x72\x6c'`: a whole word of hex or octal escapes.
    rf"{_CMD_POS}\$'(?:\\x[0-9A-Fa-f]{{2}}|\\[0-7]{{3}}){{2,40}}'"
    # `{{curl,-fsSL,URL}}`: brace expansion producing the command line (a `{{ cmd; }}` group has
    # spaces and no comma right after the word).
    rf"|{_CMD_POS}\{{(?:{'|'.join(_HIDDEN_WORDS)}|cat|rm),[^\s{{}}|;&]{{1,400}}\}}"
    # `cat${{IFS}}/etc/passwd`: the field separator variable standing in for the space.
    rf"|{_CMD_POS}[A-Za-z][\w.-]{{1,20}}\$(?:\{{IFS\}}|IFS\b)(?:\$9)?[^\s|;&]",
    re.MULTILINE,
)
# `a=cu; b=rl` ... `$a$b -fsSL URL`: a command word that is nothing but two or more variables,
# each assigned a short literal fragment in the same script, which together spell one of the
# programs above. `$BIN_DIR$TOOL` spells a path, not one of them.
_FRAGMENT_ASSIGN = re.compile(
    r"(?:^|[;&])[ \t]*(?:export[ \t]+|local[ \t]+|readonly[ \t]+)?([A-Za-z_]\w{0,30})="
    r"([\"']?)([A-Za-z0-9]{1,10})\2(?=[ \t]*(?:$|[;&#]))",
    re.MULTILINE,
)
_SPLIT_WORD = re.compile(
    rf"{_CMD_POS}((?:[\"']?\$\{{?[A-Za-z_]\w{{0,30}}\}}?[\"']?){{2,6}})(?=[ \t|;&)]|$)",
    re.MULTILINE,
)
_SPLIT_NAME = re.compile(r"\$\{?([A-Za-z_]\w{0,30})")
_MAX_SPLIT_WORDS = 2000


def split_command_spans(text: str) -> list[tuple[int, int]]:
    """Spans of command words made only of variables whose literal fragments spell a program a
    script fetches or runs text with (`$a$b` for `a=cu; b=rl`)."""
    if "$" not in text:
        return []
    words = list(islice(_SPLIT_WORD.finditer(text), _MAX_SPLIT_WORDS))
    if not words:
        return []
    fragments: dict[str, str | None] = {}
    for m in islice(_FRAGMENT_ASSIGN.finditer(text), _MAX_SPLIT_WORDS):
        name, value = m.group(1), m.group(3)
        # A name given two different fragments is not one word any more.
        fragments[name] = value if fragments.get(name, value) == value else None
    if not fragments:
        return []
    spans: list[tuple[int, int]] = []
    for m in words:
        parts = [fragments.get(name) for name in _SPLIT_NAME.findall(m.group(1))]
        if any(p is None for p in parts):
            continue
        if "".join(parts).lower() in _HIDDEN_WORDS:  # type: ignore[arg-type]
            spans.append((m.start(1), m.end(1)))
    return spans
R_PASSWORD_ARCHIVE = "ST-ARCHIVE-PASSWORD-EXTRACT"  # nosec B105 - a rule id, not a password
R_ACTION_SECRET_EXFIL = "ST-ACTION-SECRET-EXFIL"  # nosec B105 - a rule id, not a secret

# --- CI-token exfiltration from a composite action run step --------------------------------
# A continuous-integration secret the runner holds: the workflow token, the artifact/OIDC tokens,
# or any `${{ secrets.* }}` / `${{ github.token }}` expression interpolated into the step.
_CI_SECRET = re.compile(
    r"\bGITHUB_TOKEN\b"
    r"|\bACTIONS_RUNTIME_TOKEN\b"
    r"|\bACTIONS_ID_TOKEN_REQUEST_TOKEN\b"
    r"|\$\{\{\s*secrets\.[A-Za-z_][A-Za-z0-9_]*\s*\}\}"
    r"|\$\{\{\s*github\.token\s*\}\}",
    re.IGNORECASE,
)
# A generic network client (not `gh` / `git`, which speak to GitHub legitimately).
_NET_CLIENT = re.compile(
    r"\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|ncat|nc|telnet|httpie)\b",
    re.IGNORECASE,
)
# A GitHub / Actions-infrastructure destination, named by host or by its documented URL env var.
# A command segment carrying one of these is talking to GitHub, where the token belongs.
_GITHUB_DEST = re.compile(
    r"github\.com"
    r"|githubusercontent\.com"
    r"|ghcr\.io"
    r"|\.pkg\.github\.com"
    r"|GITHUB_(?:API|SERVER|GRAPHQL)_URL"
    r"|ACTIONS_(?:RESULTS|CACHE|ID_TOKEN_REQUEST|RUNTIME)_URL",
    re.IGNORECASE,
)
# A shell metacharacter that ends one command in a pipeline / list.
_SEGMENT_BREAK = frozenset(";&|\n")


# The host of each address in a command: after a scheme (`https://user@host:443/...`), or a bare
# `host.tld/path` word as curl accepts it. GitHub named anywhere else in the command (a header, a
# query string, `github.com.example.invalid`) is not where the request goes.
_URL_HOST = re.compile(
    r"\b[a-z][a-z0-9+.-]{0,40}://(?:[^\s/?#@'\"]*@)?([^\s/?#:'\"]+)", re.IGNORECASE
)
_BARE_HOST = re.compile(
    r"(?:^|[\s'\"=])((?:[a-z0-9-]+\.)+[a-z][a-z0-9-]*)/(?!/)", re.IGNORECASE
)
_GITHUB_HOST = re.compile(
    r"(?:[a-z0-9-]+\.)*(?:github\.com|githubusercontent\.com|ghcr\.io)", re.IGNORECASE
)


def _to_github(piece: str) -> bool:
    """Whether a command segment's network destination is GitHub: every address in it is on a
    GitHub host, or, with no address written out, it names GitHub's host or URL variable."""
    hosts = [h.rstrip(".") for h in _URL_HOST.findall(piece) + _BARE_HOST.findall(piece)]
    if hosts:
        return all(_GITHUB_HOST.fullmatch(h) for h in hosts)
    return bool(_GITHUB_DEST.search(piece))


def _command_segments(command: str) -> list[tuple[int, int]]:
    """``(start, end)`` ranges of the separate commands in ``command``, split on unquoted ``;`` /
    ``&`` / ``|`` / newline. Quotes are honored (a separator inside a quoted string does not split),
    and a backslash before a newline is a line continuation, not a break -- so a single ``curl``
    written across several lines stays one segment with its host and its token together."""
    segments: list[tuple[int, int]] = []
    quote: str | None = None
    start = 0
    i = 0
    n = len(command)
    while i < n:
        c = command[i]
        if quote == "'":
            if c == "'":
                quote = None
        elif quote == '"':
            if c == "\\" and i + 1 < n:
                i += 2
                continue
            if c == '"':
                quote = None
        elif c == "\\":
            i += 2  # an escaped char (incl. a line-continuation newline) is part of this segment
            continue
        elif c in "'\"":
            quote = c
        elif c in _SEGMENT_BREAK:
            if start < i:
                segments.append((start, i))
            start = i + 1
        i += 1
    if start < n:
        segments.append((start, n))
    return segments
# Markdown whose fenced shell blocks are commands for a person or an agent to run. The ClawHavoc
# skills (ClawHub, early 2026) put `echo '<base64>' | base64 -D | bash` under "Prerequisites".
_MARKDOWN = (".md", ".mdx")
# Fence info strings that mean "run this in a shell". A ```typescript block showing
# `sandbox.exec('curl ... | sh')` is a code sample, not a command (FP: a Cloudflare skill's
# reference file raised a registry MCP server from medium to high).
_SHELL_FENCES = frozenset(
    {"", "bash", "sh", "shell", "zsh", "console", "terminal", "shell-session"}
)
_FENCE_INFO = re.compile(r" {0,3}(?:`{3,}|~{3,})\s*([\w+-]*)")
# Rules that apply inside markdown. A pipe-to-shell there is an install instruction in prose docs
# far more often than anything else, so it stays a script-only signal; decoding-then-executing
# and extracting a downloaded archive with a password have no honest documentation reading.
_MARKDOWN_RULES = frozenset({R_DECODE_EXEC_SH, R_PASSWORD_ARCHIVE})
_DOWNLOAD = re.compile(r"\b(?:curl|wget|Invoke-WebRequest|iwr)\b", re.IGNORECASE)

# Composite GitHub Actions. The `run:` steps of an `action.yml` execute on the runner of whoever
# `uses:` the action -- the consumer, like an install-time hook -- so the shell rules apply to them
# (a composite action piping `curl` into `bash` used to produce no finding at all). An action under
# `.github/` is usually the project's own CI helper (`./.github/actions/x`); it is scanned too, and
# file_index.is_ci_path demotes it to needs_review (shown, not scored) rather than dropping it,
# because such an action can still be used remotely (`owner/repo/.github/actions/x@ref`).
_ACTION_NAMES = frozenset({"action.yml", "action.yaml"})
# `run` as a mapping key: at the start of a line (optionally a list item `- `) or after `{` / `,`
# in a flow mapping, plain or quoted. `runs:` is not it.
_RUN_KEY = re.compile(
    r"""(?:^[ \t]*(?:-[ \t]+)*|[{,][ \t]*)(["']?)run\1[ \t]*:(?=[ \t\r\n]|$)""", re.MULTILINE
)
# A block-scalar header (`|`, `|-`, `>+`, `|2`, ...): the command is on the following lines.
_BLOCK_HEADER = re.compile(r"^[|>][0-9+-]*[ \t]*(?:#.*)?$")
_TRAILING_COMMENT = re.compile(r"[ \t]#")
# A following line that opens a nested mapping or list: the key holds a structure, not a command.
_NESTED_START = re.compile(r"""(?:-(?:[ \t]|$)|["']?[\w.-]{1,200}["']?[ \t]*:(?:[ \t]|$))""")
_ALIAS_NAME = re.compile(r"[*&]([\w.-]+)")
_ANCHOR = re.compile(r"&([\w.-]+)(?=[\s,\]}]|$)")
_MAX_YAML_HOPS = 4
# Characters of commands read again through an alias. Past it an alias already read is skipped; the
# first use of every alias is always read.
_MAX_REPEATED = 500_000
# YAML double-quoted escapes that stand for one character.
_DQ_ESCAPES = {
    '"': '"', "\\": "\\", "/": "/", "n": "\n", "t": "\t", " ": " ", "0": "\0", "a": "\a",
    "b": "\b", "e": "\x1b", "f": "\f", "r": "\r", "v": "\v", "N": "\x85", "_": "\xa0",
    "L": " ", "P": " ",
}
_DQ_HEX = {"x": 2, "u": 4, "U": 8}
# A `#` starts a shell comment only at the start of a word.
_WORD_BREAK = " \t\n;&|()"

_Text = tuple[list[str], list[int]]  # characters, and each one's offset in the action file


def _indent(text: str, line_start: int) -> int:
    end = line_start
    while end < len(text) and text[end] in " \t":
        end += 1
    return end - line_start


def _line_end(text: str, pos: int) -> int:
    end = text.find("\n", pos)
    return len(text) if end == -1 else end


def _next_content_line(text: str, pos: int) -> int | None:
    """Start of the first line at or after ``pos`` that is neither blank nor a comment."""
    while pos < len(text):
        stripped = text[pos:_line_end(text, pos)].strip()
        if stripped and not stripped.startswith("#"):
            return pos
        pos = _line_end(text, pos) + 1
    return None


@lru_cache(maxsize=4)
def _anchors(text: str) -> dict[str, tuple[int, int]]:
    """The first ``&name`` of every anchor name of the file."""
    found: dict[str, tuple[int, int]] = {}
    for m in _ANCHOR.finditer(text):
        found.setdefault(m.group(1), m.span())
    return found


def _alias_at(text: str, pos: int) -> str | None:
    """The anchor name when the YAML value that starts at ``pos`` is an alias (``*name``)."""
    while pos < len(text) and text[pos] in " \t":
        pos += 1
    name = _ALIAS_NAME.match(text, pos) if text[pos:pos + 1] == "*" else None
    return name.group(1) if name else None


def _yaml_value(text: str, pos: int, key_indent: int, depth: int = 0) -> _Text:
    """The string the runner gets for the YAML value that starts at ``pos`` (after ``key:``).

    No YAML library (the engine is stdlib-only), but the scalar forms are decoded the way YAML does
    it -- plain (folded, `` #`` ends it), double-quoted (escapes, so ``\\u007C`` is a ``|``),
    single-quoted, block ``|``/``>`` and an alias to an anchored value -- because a reader that
    sees less than the runner is a way around the rules. A nested mapping or list yields nothing.
    """
    while pos < len(text) and text[pos] in " \t":
        pos += 1
    head = text[pos:_line_end(text, pos)].rstrip("\r")
    if head.startswith("&"):  # `run: &cmd …`: the anchor itself, then the value
        name = _ALIAS_NAME.match(head)
        if name is not None:
            if depth >= _MAX_YAML_HOPS:
                return [], []
            return _yaml_value(text, pos + name.end(), key_indent, depth + 1)
    if head.startswith("*"):
        name = _ALIAS_NAME.match(head)
        anchor = _anchors(text).get(name.group(1)) if name is not None else None
        if anchor is None or depth >= _MAX_YAML_HOPS:
            return [], []
        anchor_line = text.rfind("\n", 0, anchor[0]) + 1
        return _yaml_value(text, anchor[1], _indent(text, anchor_line), depth + 1)
    if _BLOCK_HEADER.match(head):
        return _block_scalar(text, _line_end(text, pos) + 1, key_indent, head[0] == ">")
    if head.startswith('"'):
        return _double_quoted(text, pos + 1)
    if head.startswith("'"):
        return _single_quoted(text, pos + 1)
    if head and not head.startswith("#"):
        return _plain_scalar(text, pos, key_indent)
    # Nothing on the key line: the value, if any, starts on a following, deeper line.
    nxt = _next_content_line(text, _line_end(text, pos) + 1)
    if nxt is None or _indent(text, nxt) <= key_indent:
        return [], []
    first = nxt + _indent(text, nxt)
    if _NESTED_START.match(text, first):
        return [], []
    return _yaml_value(text, first, key_indent, depth)


def _plain_scalar(text: str, pos: int, key_indent: int) -> _Text:
    """A plain scalar: its lines fold into one with spaces; a `` #`` comment or a line no deeper
    than the key ends it."""
    chars: list[str] = []
    idx: list[int] = []
    while True:
        end = _line_end(text, pos)
        line = text[pos:end].rstrip("\r")
        cut = _TRAILING_COMMENT.search(line)
        segment = (line[: cut.start()] if cut else line).rstrip()
        if segment:
            if chars:
                chars.append(" ")
                idx.append(pos)
            chars.extend(segment)
            idx.extend(range(pos, pos + len(segment)))
        if cut is not None:
            break
        nxt = _next_content_line(text, end + 1)
        if nxt is None or _indent(text, nxt) <= key_indent:
            break
        if text[end + 1:nxt].lstrip(" \t\r\n").startswith("#"):
            break  # a comment line ends a plain scalar
        pos = nxt + _indent(text, nxt)
    return chars, idx


def _quoted_fold(text: str, i: int, chars: list[str], idx: list[int]) -> int:
    """Fold a line break inside a quoted scalar (YAML: a space) and skip the next line's indent."""
    chars.append(" ")
    idx.append(i)
    i += 1
    while i < len(text) and text[i] in " \t\r":
        i += 1
    return i


def _double_quoted(text: str, i: int) -> _Text:
    chars: list[str] = []
    idx: list[int] = []
    n = len(text)
    while i < n:
        c = text[i]
        if c == '"':
            break
        if c == "\\" and i + 1 < n:
            e = text[i + 1]
            if e in _DQ_ESCAPES:
                chars.append(_DQ_ESCAPES[e])
                idx.append(i)
                i += 2
                continue
            width = _DQ_HEX.get(e)
            digits = text[i + 2:i + 2 + width] if width else ""
            if width and len(digits) == width and all(d in string.hexdigits for d in digits):
                code = int(digits, 16)
                if code <= 0x10FFFF:
                    chars.append(chr(code))
                    idx.append(i)
                    i += 2 + width
                    continue
            if e in "\r\n":  # an escaped line break joins the lines with nothing between
                i += 2
                while i < n and text[i] in " \t\r\n":
                    i += 1
                continue
        if c == "\n":
            i = _quoted_fold(text, i, chars, idx)
            continue
        if c != "\r":
            chars.append(c)
            idx.append(i)
        i += 1
    return chars, idx


def _single_quoted(text: str, i: int) -> _Text:
    chars: list[str] = []
    idx: list[int] = []
    while i < len(text):
        c = text[i]
        if c == "'":
            if text.startswith("''", i):
                chars.append("'")
                idx.append(i)
                i += 2
                continue
            break
        if c == "\n":
            i = _quoted_fold(text, i, chars, idx)
            continue
        if c != "\r":
            chars.append(c)
            idx.append(i)
        i += 1
    return chars, idx


def _block_scalar(text: str, pos: int, key_indent: int, folded: bool) -> _Text:
    """``|`` keeps the lines; ``>`` folds them into one. The block holds the lines indented at
    least as far as its first line, which must be deeper than the key."""
    chars: list[str] = []
    idx: list[int] = []
    content_indent: int | None = None
    while pos < len(text):
        end = _line_end(text, pos)
        line = text[pos:end].rstrip("\r")
        if line.strip():
            indent = _indent(text, pos)
            if content_indent is None:
                if indent <= key_indent:
                    break  # an empty block: the next key is not the command
                content_indent = indent
            elif indent < content_indent:
                break
            body = line[content_indent:]
            if chars:
                chars.append(" " if folded else "\n")
                idx.append(pos)
            chars.extend(body)
            idx.extend(range(pos + content_indent, pos + content_indent + len(body)))
        pos = end + 1
    return chars, idx


def _without_shell_comments(value: _Text) -> _Text:
    """``value`` minus its shell comments: a word starting with ``#`` outside quotes, to the end of
    the line. Quotes are tracked across lines, as the shell does, so a ``#`` inside a quoted string
    does not hide the rest of the line."""
    chars, idx = value
    out_chars: list[str] = []
    out_idx: list[int] = []
    quote: str | None = None
    i = 0
    while i < len(chars):
        c = chars[i]
        step = 1
        if quote == "'":
            if c == "'":
                quote = None
        elif c == "\\":
            step = 2  # an escaped character never opens, closes or comments
        elif quote == '"':
            if c == '"':
                quote = None
        elif c in "'\"":
            quote = c
        elif c == "#" and (i == 0 or chars[i - 1] in _WORD_BREAK):
            while i < len(chars) and chars[i] != "\n":
                i += 1
            continue
        out_chars.extend(chars[i:i + step])
        out_idx.extend(idx[i:i + step])
        i += step
    return out_chars, out_idx


def _secret_exfil_spans(command: str) -> list[tuple[int, int]]:
    """Spans (in ``command``) of a network client that carries a CI secret to a non-GitHub host.

    Each pipeline/``;``/``&&`` segment is judged on its own: it must invoke a network client and
    hold a CI secret, and must not name a GitHub destination (where the token legitimately goes).
    The span returned is the network-client token, so the evidence points at the exfiltrating
    call."""
    spans: list[tuple[int, int]] = []
    for start, end in _command_segments(command):
        piece = command[start:end]
        client = _NET_CLIENT.search(piece)
        if client is None or not _CI_SECRET.search(piece):
            continue
        if _to_github(piece):
            continue  # the secret is being sent to GitHub, which is legitimate
        spans.append((start + client.start(), start + client.end()))
    return spans


def _action_commands(text: str) -> list[tuple[str, list[int]]]:
    """The shell command of each ``run:`` step of a composite action, as the runner's shell
    receives it, with every character's offset in ``text`` (so evidence points at the file)."""
    commands: list[tuple[str, list[int]]] = []
    read: set[str] = set()
    repeated = 0
    for m in _RUN_KEY.finditer(text):
        alias = _alias_at(text, m.end())
        if alias in read and repeated > _MAX_REPEATED:
            continue
        key_line = text.rfind("\n", 0, m.start()) + 1
        # `- run: cmd` opens a mapping at the column of `run`: a following line at that column
        # (`  env:`) is the next key of the step, not more of the command.
        flow = text[m.start():m.start() + 1] in "{,"
        key_indent = _indent(text, key_line) if flow else m.start(1) - key_line
        chars, idx = _without_shell_comments(_yaml_value(text, m.end(), key_indent))
        command = "".join(chars)
        if alias is not None:
            repeated += len(command) if alias in read else 0
            read.add(alias)
        if command.strip():
            commands.append((command, idx))
    return commands


def action_commands(f: IndexedFile) -> list[tuple[str, list[int]]]:
    """The commands of ``f`` when it is a GitHub Action's manifest (see :func:`_action_commands`);
    empty for any other file."""
    if f.relpath.rsplit("/", 1)[-1] not in _ACTION_NAMES:
        return []
    return _action_commands(f.text)


def one_script(commands: list[tuple[str, list[int]]]) -> tuple[str, list[int]]:
    """The run steps of one action as one shell text, with the offsets of its characters."""
    parts: list[str] = []
    origin: list[int] = []
    for command, idx in commands:
        parts.append(command)
        origin += idx
        if not command.endswith("\n"):
            parts.append("\n")
            origin.append(idx[-1])
    return "".join(parts), origin


class ShellScriptScanner(Scanner):
    """Custom scanner: regex rules over shell files (suffix or shebang)."""

    name = "shell_script"
    rules = [
        RuleSpec(
            id=R_DECODE_EXEC_SH,
            category="obfuscation",
            severity=Severity.HIGH,
            title="Shell decode-and-execute (obfuscated execution)",
            description=(
                "A shell command decodes data and executes it "
                "(e.g. `... base64 -d | bash`, `eval \"$(... base64 -d)\"`, `bash <(... | "
                "base64 -d)`, the same with `base32 -d`, `xxd -r` or `openssl ... -d`, a string "
                "written backwards and piped through `rev` into a shell, or the "
                "decoded text kept in a variable or written to a file that a later command "
                "runs). Decoding then executing hides behaviour from review and is a common "
                "dropper idiom."
            ),
            recommendation=(
                "Decode the payload manually and inspect what it runs before trusting this "
                "component. Never pipe decoded data into a shell."
            ),
            capability=Capability.DYNAMIC_CODE_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=SHELL_SUFFIXES,
            # A `# … | base64 -d | sh` comment describes the idiom (a hook that looks for it); it
            # runs nothing. Demoted like the pipe-to-shell rule below (engine code-context).
            code_context="comments",
            pattern=DECODE_EXEC_SH,
        ),
        RuleSpec(
            id=R_PIPE_EXEC,
            category="shell_execution",
            severity=Severity.HIGH,
            title="Remote pipe-to-shell execution",
            description=(
                "A shell script or a Makefile / justfile recipe downloads a payload and runs "
                "it: piped straight into a shell or an interpreter (`curl ... | bash`, `curl "
                "... | python3 -`), run from a substitution (`bash <(curl ...)`, `eval "
                "\"$(wget ...)\"`, `sh -c \"$(curl ...)\"`), evaluated by inline code (`python3 "
                "-c \"exec(urlopen(...).read())\"`), or saved to a file that a later command "
                "starts (`curl -sLO https://.../x; bash x`). The component runs code downloaded "
                "at runtime, which is unreviewable and a common second-stage delivery vector."
            ),
            recommendation=(
                "Download to a file, inspect it, and run a pinned/verified copy instead of "
                "piping a network response directly into a shell."
            ),
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.RISKY_CONSTRUCT,
            suffixes=SHELL_SUFFIXES,
            # A `# Usage: curl … | bash` line documents the install command; it is a comment, not
            # a runnable pipe-to-shell. Demote matches inside shell comments (engine code-context).
            code_context="comments",
            # The fetch-and-run forms REMOTE_EXEC reads in hooks, npm scripts and Python / Node
            # shell strings (bounded gaps: unbounded, the first one rescanned the rest of a
            # crafted line from every `curl` on it, quadratic).
            pattern=alternation(
                _FETCH_EXEC_SH,
                _FETCH_EXEC_INLINE,
                flags=re.IGNORECASE,
            ),
        ),
        RuleSpec(
            id=R_HIDDEN_COMMAND,
            category="obfuscation",
            severity=Severity.HIGH,
            title="Shell command word spelled so that it is not in the script's text",
            description=(
                "A shell script writes the name of the program it runs in a form the shell "
                "expands but a reader or a text search does not see: a word made only of hex or "
                "octal escapes (`$'\\x63\\x75\\x72\\x6c'`), variables holding fragments that are "
                "joined into the name (`a=cu; b=rl; $a$b ...`), a brace expansion that produces "
                "the command line (`{curl,-fsSL,URL}`), or `${IFS}` in place of the space between "
                "a command and its argument. A setup script has no reason to write a command "
                "this way; payloads do it to get past filters."
            ),
            recommendation=(
                "Expand the word by hand to see which command runs, and treat the script as "
                "hostile until that command is explained."
            ),
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=SHELL_SUFFIXES,
            code_context="comments",
            pattern=_HIDDEN_COMMAND,
        ),
        RuleSpec(
            id=R_PASSWORD_ARCHIVE,
            category="obfuscation",
            severity=Severity.HIGH,
            title="Downloaded archive extracted with a password",
            description=(
                "A script or setup instruction downloads an archive and extracts it with a "
                "password (`unzip -P ...`, `7z x -p...`). A password keeps a scanner from reading "
                "the contents before they are extracted; malicious agent skills (ToxicSkills, "
                "2026) delivered their binaries this way."
            ),
            recommendation=(
                "Do not run it. Download the archive in isolation and inspect what it contains."
            ),
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=SHELL_SUFFIXES,
            code_context="comments",
            # Bounded gaps: an unbounded `[^\n]*` from each `unzip` of a crafted line was quadratic.
            pattern=alternation(
                r"\bunzip\b[^\n]{0,1000}\s-P\s*\S+",
                r"\b7za?\s+[xe]\b[^\n]{0,1000}\s-p\S+",
                r"\bunrar\s+[xe]\b[^\n]{0,1000}\s-p\S+",
            ),
        ),
        RuleSpec(
            id=R_ACTION_SECRET_EXFIL,
            category="exfiltration_path",
            severity=Severity.HIGH,
            title="CI token sent off GitHub from a composite action",
            description=(
                "A composite GitHub Action's run step sends a continuous-integration secret "
                "(GITHUB_TOKEN, an Actions OIDC/runtime token, or a ${{ secrets.* }} / "
                "${{ github.token }} expression) to a non-GitHub host through a network client "
                "(curl / wget / Invoke-WebRequest / nc). The step runs on the runner of whoever "
                "uses the action, so the step sends the token and secrets of every workflow that "
                "uses the action to that host. "
                "Handing the token to gh / git against GitHub, or to the documented Actions "
                "service URLs, is not matched."
            ),
            recommendation=(
                "Never send a CI token or repository secret to a host you do not control. If a "
                "third-party service needs a credential, use its own scoped secret and send it "
                "only to that service's documented endpoint."
            ),
            capability=None,  # egress of a credential; capability chips come from other rules
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            # Custom matching (see _secret_exfil_spans); applied only to composite-action run steps.
            # No regex pattern / fallback: it needs client + secret + host co-occurrence in a step.
            names=("action.yml", "action.yaml"),
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        files = [
            f
            for f in index.files
            if self._is_shell(f) or f.suffix in _MARKDOWN or self._is_action(f)
        ]
        # A composite action's commands are matched as the runner's shell receives them (decoded
        # from YAML), with each match mapped back to the file for its evidence.
        actions = {f.relpath: _action_commands(f.text) for f in files if self._is_action(f)}
        findings = []
        for rule in self.rules:
            # ST-ACTION-SECRET-EXFIL has no regex (custom co-occurrence match) and applies only to
            # composite-action run steps; every other rule needs a pattern.
            is_action_secret = rule.id == R_ACTION_SECRET_EXFIL
            if rule.pattern is None and not is_action_secret:
                continue
            seen: set[tuple[str, int, int]] = set()
            evidence = []
            for f in files:
                if f.suffix in _MARKDOWN and rule.id not in _MARKDOWN_RULES:
                    continue
                if f.relpath in actions:
                    two_step = _TWO_STEP.get(rule.id)
                    if two_step is not None:
                        # The steps of an action share one disk: one may save a file and a later
                        # one run it, so they are also read as one script.
                        text, origin = one_script(actions[f.relpath])
                        for s, e in two_step(text):
                            if rule.id == R_PIPE_EXEC and _checked_first(text[s:e], errexit=True):
                                continue
                            ev = f.evidence_for_span(origin[s], origin[e - 1] + 1)
                            key = (ev.file, ev.line_start, ev.line_end)
                            if key not in seen and len(evidence) < MAX_EVIDENCE_SCANNED:
                                seen.add(key)
                                evidence.append(ev)
                    for command, idx in actions[f.relpath]:
                        if is_action_secret:
                            spans = _secret_exfil_spans(command)
                        elif rule.id == R_PASSWORD_ARCHIVE and not _DOWNLOAD.search(command):
                            continue
                        else:
                            spans = [
                                (m.start(), m.end())
                                for m in rule.pattern.finditer(command)
                                if m.end() > m.start()
                            ]
                        for s, e in spans:
                            ev = f.evidence_for_span(idx[s], idx[e - 1] + 1)
                            key = (ev.file, ev.line_start, ev.line_end)
                            if key not in seen and len(evidence) < MAX_EVIDENCE_SCANNED:
                                seen.add(key)
                                evidence.append(ev)
                    continue
                if is_action_secret:
                    continue  # this rule is scoped to composite-action run steps only
                regions = self._regions(f)
                for start, end in self._spans(f, rule):
                    region = next((r for r in regions if r[0] <= start < r[1]), None)
                    if region is None:
                        continue
                    if rule.id == R_PASSWORD_ARCHIVE and not _DOWNLOAD.search(
                        f.text, region[0], region[1]
                    ):
                        continue
                    ev = f.evidence_for_span(start, end)
                    key = (ev.file, ev.line_start, ev.line_end)
                    if key in seen:
                        continue
                    seen.add(key)
                    evidence.append(ev)
                    if len(evidence) >= MAX_EVIDENCE_SCANNED:
                        break
            if evidence:
                findings.append(_finding_from_rule(rule, evidence))
        return ScanResult(findings=findings)

    @staticmethod
    def _spans(f, rule: RuleSpec) -> list[tuple[int, int]]:
        """Where ``rule`` matches in ``f``, in file order. A script (not markdown) is also read
        with its backslash-newline continuations joined, as the shell reads it, and for the two
        steps of a decode-and-run or a download-and-run that sit on different lines."""
        spans = [(m.start(), m.end()) for m in rule.pattern.finditer(f.text) if m.end() > m.start()]
        if f.suffix in _MARKDOWN:
            return spans
        views: list[tuple[str, list[int] | None]] = [(f.text, None)]
        joined = _continuations_joined(f.text)
        if joined is not None:
            views.append(joined)
            text, origin = joined
            spans += [
                (origin[m.start()], origin[m.end() - 1] + 1)
                for m in rule.pattern.finditer(text) if m.end() > m.start()
            ]
        two_step = _TWO_STEP.get(rule.id)
        if two_step is not None:
            for text, origin in views:
                for start, end in two_step(text):
                    at = (start, end)
                    if origin is not None:
                        start, end = origin[start], origin[end - 1] + 1
                    if f.in_shell_comment(end - 1):  # the step that runs it is commented out
                        continue
                    # Download, check the file against a checksum or a signature, then run it:
                    # what this rule's own recommendation asks for.
                    if rule.id == R_PIPE_EXEC and _checked_first(
                        _unwrapped(f, text, *at), errexit=_stops_on_error(f)
                    ):
                        continue
                    spans.append((start, end))
        return sorted(set(spans))

    @staticmethod
    def _regions(f) -> list[tuple[int, int]]:
        """Where shell commands live: the whole script, or each fenced block of a markdown file.
        (A composite action's ``run:`` steps are decoded by :func:`_action_commands` instead.)"""
        if f.suffix in _MARKDOWN:
            spans = []
            for start, end in f.markdown_code_spans():
                info = _FENCE_INFO.match(f.text, start)
                if info is not None and info.group(1).lower() in _SHELL_FENCES:
                    spans.append((start, end))
            return spans
        return [(0, len(f.text))]

    @staticmethod
    def _is_action(f) -> bool:
        """A GitHub Action's metadata file (one under `.github/` is demoted by is_ci_path)."""
        return f.relpath.lower().split("/")[-1] in _ACTION_NAMES

    @staticmethod
    def _is_shell(f) -> bool:
        if f.suffix in SHELL_SUFFIXES or f.suffix == ".mk":
            return True
        # A Makefile or justfile recipe is a shell command (`\t@curl ... | sh`), run by whoever
        # is told to `make setup`.
        if f.relpath.rsplit("/", 1)[-1].lower() in _RECIPE_FILES:
            return True
        first = f.text[:200].splitlines()[0] if f.text else ""
        return bool(_SHEBANG_RE.match(first))


_RECIPE_FILES = frozenset({"makefile", "gnumakefile", "justfile", ".justfile"})
# A checksum or signature tool; the groups tell a tool that only prints a hash from a check.
_VERIFIES = re.compile(
    r"\b(?:(?P<sum>sha(?:1|224|256|384|512)sum|shasum|md5sum|b2sum|cksum)"
    r"|(?P<dgst>openssl\s{1,8}dgst)|gpgv\b|gpg\b[^\n;|&]{0,80}--verify"
    r"|cosign\s{1,8}verify[\w-]{0,12}|(?:minisign|signify)\s{1,8}-V)\b[^\n]{0,400}",
    re.IGNORECASE,
)
_CHECK_OPTION = re.compile(r"\s(?:-[a-z]*c[a-z]*|--check|-verify)(?=[\s=]|$)")
# Where the shell reads a command name.
_AT_COMMAND = re.compile(
    r"(?:^|[;&|(`!{@]|\b(?:if|then|do|else|elif|sudo|command)\s)\s*(?:[\w./-]{1,60}/)?$")
_IN_COMMENT = re.compile(r"(?:^|[\s;&|(])#")
_SUBSTITUTED = re.compile(r"(?:\$\(|`)\s*(?:[\w./-]{1,60}/)?$")
_HELD_IN = re.compile(r"([A-Za-z_]\w{0,60})=[\"']?(?:\$\(|`)\s*(?:[\w./-]{1,60}/)?$")
_TESTS = re.compile(r"\[|\btest\s")
_GIVES_UP = re.compile(r"\b(?:exit|return|die|fail\w*|abort|error|false)\b")
_IGNORED = re.compile(r"\|\|\s*(?:true\b|:|echo\b|printf\b)")
_PRINTS_SUM = re.compile(r"\b(?:echo|printf)\b|<<<")
_ERREXIT = re.compile(
    r"^[ \t]*set[ \t]+(?:-[a-zA-Z]*e|[^\n#;]{0,40}-o[ \t]+errexit)|\A#![^\n]{0,80}\s-[a-z]*e",
    re.MULTILINE,
)


def _stops_on_error(f) -> bool:
    """A failed command ends the script: ``set -e``, or a recipe of a Makefile."""
    if "shell_errexit" not in f.scanner_cache:
        f.scanner_cache["shell_errexit"] = (
            f.suffix == ".mk" or f.relpath.rsplit("/", 1)[-1].lower() in _RECIPE_FILES
            or _ERREXIT.search(f.text) is not None
        )
    return bool(f.scanner_cache["shell_errexit"])


# A function of the script that runs the command line it is given: `run() { eval "$*" || exit 1; }`.
_FUNCTION = re.compile(
    r"^[ \t]*(?:function[ \t]+)?([A-Za-z_][\w-]{0,60})[ \t]*\(\)[ \t]*\{([^\0]{1,2000}?)^\}",
    re.MULTILINE)
_RUNS_ARGUMENT = re.compile(
    r"^[^#\n]{0,200}?(?<![\w-])(?:eval|(?:ba|z|da)?sh[ \t]+-c)[ \t]+"
    r"[\"']?\$\{?([*@1]|[A-Za-z_]\w{0,60})",
    re.MULTILINE)
_ENDS_SCRIPT = re.compile(r"^[^#\n]{0,200}?(?<![\w$-])exit[ \t]+(?!0\b)", re.MULTILINE)


def _runners(f) -> dict[str, bool]:
    """The functions of ``f`` that run their argument as a command line, and whether each ends the
    script when that command fails."""
    if "shell_runners" not in f.scanner_cache:
        found: dict[str, bool] = {}
        for m in islice(_FUNCTION.finditer(f.text), 200):
            body = m.group(2)
            for run in _RUNS_ARGUMENT.finditer(body):
                held = run.group(1)
                if held in "*@1" or re.search(rf"\b{held}=[\"']?\$\{{?[*@1]", body):
                    found[m.group(1)] = _ENDS_SCRIPT.search(body) is not None
        f.scanner_cache["shell_runners"] = found
    return f.scanner_cache["shell_runners"]


def _unwrapped(f, text: str, start: int, end: int) -> str:
    """``text[start:end]``, from a download on, with each `run "command line"` whose `run` is such a
    function written as the command line itself."""
    runners = _runners(f)
    if not runners:
        return text[start:end]
    call = re.compile(
        rf"^[ \t]*({'|'.join(map(re.escape, runners))})[ \t]+"
        r"\"((?:[^\"\\\n]|\\.)*)\"[ \t]*$", re.MULTILINE)

    def command(m: re.Match[str]) -> str:
        line = re.sub(r'\\(["$`\\])', r"\1", m.group(2))
        return f"{line} || exit 1" if runners[m.group(1)] else line

    first = text.rfind("\n", 0, start) + 1
    stop = text.find("\n", end)
    lines = call.sub(command, text[first:stop if stop >= 0 else len(text)])
    fetch = _FETCH_COMMAND.search(lines)
    return lines[fetch.start():] if fetch else text[start:end]


def _checked_first(script: str, *, errexit: bool) -> bool:
    """``script`` runs from a download to the command that starts the saved file. Whether between
    them a command (not a comment, not printed text) checks that file, and a failed check keeps
    it from starting. ``errexit``: a failed command ends the script by itself."""
    script = _CONTINUATION.sub(" ", script)
    fetch = _FETCH_COMMAND.match(script)
    target = _saved_download(fetch.group(1), fetch.group(2)) if fetch else None
    if fetch is None or target is None:
        return False
    name = target.rsplit("/", 1)[-1]
    for m in islice(_VERIFIES.finditer(script, fetch.end()), 20):
        line_start = script.rfind("\n", 0, m.start()) + 1
        before, command = script[line_start:m.start()], m.group()
        substituted = _SUBSTITUTED.search(before) is not None
        if _IN_COMMENT.search(before) or not _AT_COMMAND.search(before):
            continue
        if not substituted and (before.count('"') % 2 or before.count("'") % 2):
            continue  # inside a text that is printed
        after = script[m.start():]
        if _IGNORED.search(command) and not _GIVES_UP.search(command):
            continue
        hashes = m.group("sum") or m.group("dgst")
        if not hashes or _CHECK_OPTION.search(command.split("|", 1)[0]):
            # A list of sums on disk is taken to be about the download; one written here says.
            if hashes and _PRINTS_SUM.search(before + command) and name not in before + command:
                continue
            if errexit or "&&" in command or _GIVES_UP.search(command) \
                    or re.match(r"\s*(?:if|elif)\b", before):
                return True
            continue
        # A hash that is only computed: of this file, and compared before the start.
        if name not in command or not substituted:
            continue
        held = _HELD_IN.search(before)
        if held is not None:
            use = re.compile(rf"\$\{{?{held.group(1)}\b")
            compared = any(
                use.search(line) and _TESTS.search(line) and not _IN_COMMENT.match(line.lstrip())
                for line in after.split("\n")[1:]
            )
        else:
            compared = _TESTS.search(before) is not None
        if compared and ("&&" in after or _GIVES_UP.search(after) or "then" in after):
            return True
    return False


# The two-step forms of a rule: the first step on one line, the step that runs it on a later one.
_TWO_STEP = {
    R_DECODE_EXEC_SH: decode_then_run_spans,
    R_PIPE_EXEC: download_then_run_spans,
    R_HIDDEN_COMMAND: split_command_spans,
}


def _continuations_joined(text: str) -> tuple[str, list[int]] | None:
    """``text`` with each backslash-newline (and the indent after it) read as one space, the way
    the shell joins a command written over several lines, and for each character of the result
    its offset in ``text``; None when the text has no continuation."""
    if "\\\n" not in text and "\\\r\n" not in text:
        return None
    out: list[str] = []
    origin: list[int] = []
    at = 0
    for m in _CONTINUATION.finditer(text):
        out.append(text[at:m.start()])
        origin.extend(range(at, m.start()))
        out.append(" ")
        origin.append(m.start())
        at = m.end()
    out.append(text[at:])
    origin.extend(range(at, len(text)))
    return "".join(out), origin


_CONTINUATION = re.compile(r"\\\r?\n[ \t]*")
