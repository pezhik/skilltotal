"""A GitHub Actions *workflow* that harvests secrets and ships them off GitHub or past the log mask.

The GhostAction wave (CSA, Oct 2026) pushed a workflow under ``.github/workflows/`` whose name
looks like routine security tooling (``security-audit`` / ``security-check`` style) to hundreds of
compromised repositories. It checks the repo out at full depth (``fetch-depth: 0``), walks the
whole git history for a dozen credential regexes led by AI-provider key prefixes (Anthropic,
OpenAI-project, OpenRouter) plus AWS / GitHub / Google / Slack, maps the Actions secrets into its
environment, and posts the results to a hard-coded bare IP over plain HTTP.

The December 2026 fork pull-request wave put the step into the pull request itself: the whole
environment (``env``, ``printenv``) or every secret (``toJSON(secrets)``) piped to a network
client, a named secret posted to a public notification or request-capture host (``ntfy.sh``,
``webhook.site``), and secrets run through ``base64`` / ``xxd`` before they reach the log or a
file the workflow uploads as an artifact. GitHub masks a secret's value in the log; it does not
recognise the encoded value, so the log and a public artifact then carry the secret in the clear.

Unlike a composite action (``action.yml``, handled by ``shell_script``), a workflow runs on the
*scanned* repository's own CI with that repository's secrets, so a scan of the repo should flag
it. The engine otherwise demotes ``.github/workflows/`` evidence as the project's own CI config;
these rules are listed in ``engine._CI_SCORED_RULES`` so they still score. Every rule keys on the
act: a dump or an encoding of secrets that reaches a network sink, the log or an uploaded
artifact. How a project configures its CI (triggers, permissions, pinning) is out of scope.

* ``ST-WORKFLOW-HISTORY-EXFIL``: a search for several providers' key prefixes plus an upload off
  GitHub (GhostAction).
* ``ST-WORKFLOW-SECRETS-DUMP-EXFIL``: every secret (``toJSON(secrets)``) in a workflow that uploads
  off GitHub, or one command that hands the whole environment to a network client whose
  destination is not GitHub (``env | xxd -p | curl -d @- ...``), directly or through a file it
  writes first.
* ``ST-WORKFLOW-SECRET-DROP-HOST``: a secret sent in a request to a public request-capture,
  paste or notification host (``ntfy.sh``, ``webhook.site``, Pipedream request bins, interactsh /
  OAST, Discord webhooks). The host's own credentials are left alone: an ntfy access token in
  the ``Authorization`` header or ``-u``, a topic or webhook path kept as a secret.
* ``ST-WORKFLOW-SECRET-MASK-BYPASS``: a secret, every secret or the whole environment printed
  through an encoder (``base64``, ``xxd``, ``od``, ``rev``; not a ``-d`` decode) to the log or the
  step summary, or into a file an ``actions/upload-artifact`` step of the same workflow uploads.
  A value encoded and captured (``AUTH=$(echo -n "$U:$P" | base64)``) or written to
  ``$GITHUB_ENV`` / ``$GITHUB_OUTPUT`` is how a Basic-auth header is built, and is not matched.

Detection is regex and a shell-word reading of the workflow's decoded ``run:`` steps; nothing is
executed.
"""

from __future__ import annotations

import fnmatch
import re
import shlex
from collections.abc import Iterator

from skilltotal.file_index import FileIndex, IndexedFile
from skilltotal.models import Evidence, Severity, ThreatClass
from skilltotal.scanners.base import (
    MAX_EVIDENCE_SCANNED,
    RuleSpec,
    Scanner,
    ScanResult,
    _finding_from_rule,
)
from skilltotal.scanners.secret_exfil import _INLINE_NET, _command_lines, _loopback
from skilltotal.scanners.secret_exfil import ENV_COMMAND as _ENV_COMMAND
from skilltotal.scanners.shell_script import (
    _BARE_HOST,
    _NET_CLIENT,
    _URL_HOST,
    _action_commands,
    _command_segments,
    _indent,
    _to_github,
    _yaml_value,
)

R_WORKFLOW_HISTORY_EXFIL = "ST-WORKFLOW-HISTORY-EXFIL"
R_WORKFLOW_SECRETS_DUMP_EXFIL = "ST-WORKFLOW-SECRETS-DUMP-EXFIL"  # nosec B105 - rule id, not a credential
R_WORKFLOW_SECRET_DROP_HOST = "ST-WORKFLOW-SECRET-DROP-HOST"  # nosec B105 - rule id, not a credential
R_WORKFLOW_SECRET_MASK_BYPASS = "ST-WORKFLOW-SECRET-MASK-BYPASS"  # nosec B105 - rule id, not a credential

# `${{ toJSON(secrets) }}` / `${{ secrets }}`: the whole secrets context in one value, not one
# named secret.
_SECRETS_DUMP = re.compile(
    r"\btoJSON\(\s{0,3}secrets\s{0,3}\)|\$\{\{\s{0,3}secrets\s{0,3}\}\}", re.IGNORECASE
)
# The same, or the whole `env` context, inside one command.
_ALL_SECRETS = re.compile(
    r"\btoJSON\(\s{0,3}(?:secrets|env)\s{0,3}\)|\$\{\{\s{0,3}secrets\s{0,3}\}\}", re.IGNORECASE
)

# Credential-key prefixes a harvest greps for. Grouped so distinct providers can be counted: a
# single prefix is ordinary (a repo's own secret-scan allow-list), several together is a sweep.
_KEY_PREFIXES: tuple[re.Pattern[str], ...] = (
    re.compile(r"sk-ant-"),                       # Anthropic
    re.compile(r"sk-proj-|sk-[A-Za-z0-9]{20}"),   # OpenAI (project / legacy)
    re.compile(r"sk-or-v1-"),                      # OpenRouter
    re.compile(r"\bAKIA[0-9A-Z]"),                 # AWS
    re.compile(r"ghp_|gho_|ghs_|github_pat_"),     # GitHub
    re.compile(r"glpat-"),                          # GitLab
    re.compile(r"AIza[0-9A-Za-z_\-]"),             # Google / Firebase
    re.compile(r"xox[baprs]-"),                     # Slack
    re.compile(r"SG\.[A-Za-z0-9_\-]{10,}"),        # SendGrid
)
_WORKFLOW_RE = re.compile(r"(?:^|/)\.github/workflows/[^/]+\.ya?ml$", re.IGNORECASE)

# --- what a run step holds ----------------------------------------------------------------------
# An expression that reads a secret: `${{ secrets.NPM_TOKEN }}`, `${{ secrets['X'] || '' }}`,
# `${{ github.token }}`.
_SECRET_EXPR = re.compile(
    r"\$\{\{(?:(?!\}\})[^\n]){0,300}?\b(?:secrets|github\.token)\b(?:(?!\}\})[^\n]){0,300}?\}\}",
    re.IGNORECASE,
)
_ANY_EXPR = re.compile(r"\$\{\{(?:(?!\}\})[^\n]){0,600}\}\}")
_EXPR_BREAKS = re.compile(r"[\s'\"]")
# Tokens the runner puts into a step's environment on its own.
_RUNNER_TOKENS = ("ACTIONS_RUNTIME_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_TOKEN")
_ENV_BLOCK = re.compile(r"^([ \t]*)(?:-[ \t]+)?env[ \t]*:[ \t]*(?:#.*)?$", re.MULTILINE)
_ENV_ENTRY = re.compile(r"[ \t]*([A-Za-z_][A-Za-z0-9_]{0,100})[ \t]*:[ \t]*(.*)")
# Public request-capture, paste and notification hosts: whoever knows the address reads what is
# sent there. Discord counts only for its webhook path.
_DROP_HOST = re.compile(
    r"(?:[a-z0-9-]{1,63}\.){0,4}(?:ntfy\.sh|webhook\.site|pipedream\.net|requestbin\.(?:com|net)"
    r"|requestcatcher\.com|hookbin\.com|interact\.sh|interactsh\.com"
    r"|oast\.(?:fun|live|me|online|pro|site)|oastify\.com|burpcollaborator\.net"
    r"|transfer\.sh|0x0\.st|paste\.ee|pastebin\.com|termbin\.com|file\.io"
    r"|discord(?:app)?\.com)",
    re.IGNORECASE,
)
_DISCORD = re.compile(r"(?:^|\.)discord(?:app)?\.com$", re.IGNORECASE)
_DISCORD_WEBHOOK = re.compile(r"discord(?:app)?\.com/api/webhooks/", re.IGNORECASE)
# Hosts whose publish API takes its own access token: the token sent there is being used.
_OWN_AUTH_HOST = re.compile(r"(?:^|\.)(?:ntfy\.sh|pipedream\.net)$", re.IGNORECASE)
# Hosts where a secret written as a whole path segment is the address itself (a private ntfy
# topic, a Discord webhook's id and token): whoever reads the topic must already know it.
_SECRET_PATH_HOST = re.compile(r"(?:^|\.)(?:ntfy\.sh|discord(?:app)?\.com)$", re.IGNORECASE)
_AUTH_OPTION = re.compile(
    r"(?:-H|--header)[ \t]*=?[ \t]*([\"']?)[ \t]*(?:Proxy-)?Authorization[ \t]*:[^\"'\n]*"
    r"|(?<![\w-])(?:-u|--user)[ \t]*=?[ \t]*[\"']?[^\s\"']*"
    r"|[?&]auth=[^\s\"'&]*",
    re.IGNORECASE,
)
_URL_WORD = re.compile(r"https?://([^/\s\"'?#:]+)(?::\d+)?(/[^\s\"'?#]*)?", re.IGNORECASE)
# Options of a network client whose value is data sent, not where it goes.
_BODY_OPTIONS = frozenset({
    "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--data-ascii", "--json",
    "-F", "--form", "--form-string", "-H", "--header", "-u", "--user", "-A", "--user-agent",
    "-e", "--referer", "-b", "--cookie", "--post-data", "--body-data", "-Body", "-Headers",
})
_SHORT_BODY = re.compile(r"-[dFHuAeb].")
# An encoder that turns a value into text the log mask does not know. A decode is not one.
_ENCODER = re.compile(
    r"^\s*(?:sudo\s+)?(?:base64|base32|basenc|xxd|hexdump|od|rev|openssl\s+(?:enc\s+)?-?base64)"
    r"(?=$|\s)",
    re.IGNORECASE,
)
_DECODE_FLAG = re.compile(r"\s(?:-[a-zA-Z]*[dDr][a-zA-Z]*|--decode|--reverse|-base64\s+-d)(?=$|\s)")
# A command that prints its arguments or a stream: where a secret enters a pipeline.
_PRINTER = re.compile(r"^\s*(?:sudo\s+)?(?:echo|printf|cat|Write-Output|Write-Host)\b", re.I)
_HERE_STRING = re.compile(r"<<<")
# Commands that pass a stream through to the log unchanged in kind.
_PASS_THROUGH = re.compile(
    r"^\s*(?:base64|base32|basenc|xxd|hexdump|od|rev|tr|fold|cat|head|tail|cut|sed|awk|tee|"
    r"sort|uniq|paste|column|echo|printf|openssl)\b",
    re.IGNORECASE,
)
_REDIRECT = re.compile(r"(?<![<0-9&])(?:[12])?>>?[ \t]*([\"']?)([^\s\"';&|<>]+)\1")
_TEE = re.compile(r"^\s*tee\s+(?:-a\s+)?([\"']?)([^\s\"';&|<>]+)\1")
_RUNNER_FILE = re.compile(r"^\$\{?GITHUB_(ENV|OUTPUT|PATH|STATE|STEP_SUMMARY)\}?$")
_LOG_FILE = frozenset({"/dev/stdout", "/dev/stderr", "/dev/tty"})
_UPLOAD_ARTIFACT = re.compile(
    r"^([ \t]*)(?:-[ \t]+)?uses[ \t]*:[ \t]*[\"']?actions/upload-(?:pages-)?artifact@",
    re.MULTILINE,
)
_PATH_KEY = re.compile(r"^([ \t]*)path[ \t]*:", re.MULTILINE)
_STEP_START = re.compile(r"^([ \t]*)-[ \t]", re.MULTILINE)


def _is_workflow(f: IndexedFile) -> bool:
    return bool(_WORKFLOW_RE.search(f.relpath.replace("\\", "/")))


def _distinct_prefixes(text: str) -> int:
    return sum(1 for pat in _KEY_PREFIXES if pat.search(text))


def _secret_env_names(text: str) -> frozenset[str]:
    """Names an ``env:`` block of the workflow (workflow, job or step level) maps to a secret."""
    names = set(_RUNNER_TOKENS)
    lines = text.split("\n")
    starts = [0]
    for line in lines[:-1]:
        starts.append(starts[-1] + len(line) + 1)
    for m in _ENV_BLOCK.finditer(text):
        base = len(m.group(1))
        line_no = text.count("\n", 0, m.start()) + 1
        for line in lines[line_no:line_no + 500]:
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            if _indent(line, 0) <= base:
                break
            entry = _ENV_ENTRY.match(line)
            if entry and _SECRET_EXPR.search(entry.group(2)):
                names.add(entry.group(1))
    return frozenset(names)


def _secret_refs(statement: str, names: frozenset[str]) -> list[tuple[int, int]]:
    """Spans of the secrets ``statement`` reads: an expression, or a variable the workflow maps
    to a secret (``$TOKEN``, ``${TOKEN}``, ``$env:TOKEN``)."""
    spans = [(m.start(), m.end()) for m in _SECRET_EXPR.finditer(statement)]
    if "$" in statement:
        for m in re.finditer(r"\$(?:env:|\{)?([A-Za-z_][A-Za-z0-9_]*)", statement):
            if m.group(1) in names:
                spans.append((m.start(), m.end() + (1 if statement[m.end():m.end() + 1] == "}"
                                                    else 0)))
    return sorted(spans)


def _hosts_in(word: str) -> list[str]:
    hosts = _URL_HOST.findall(word) + _BARE_HOST.findall(word)
    return [h.rstrip(".").lower() for h in hosts]


def _destinations(piece: str) -> list[str] | None:
    """The hosts a network-client command ``piece`` sends to: its address words, not the values
    of its data, header and user options. None when the words cannot be read."""
    plain = _ANY_EXPR.sub("__expr__", piece)
    try:
        words = shlex.split(plain, posix=True)
    except ValueError:
        return None
    client = next(
        (i for i, w in enumerate(words) if _NET_CLIENT.fullmatch(w.rsplit("/", 1)[-1])), None
    )
    if client is None:
        return None
    hosts: list[str] = []
    skip = False
    for word in words[client + 1:]:
        if skip:
            skip = False
            continue
        if word.startswith("-"):
            name = word.split("=", 1)[0]
            if name in _BODY_OPTIONS:
                skip = "=" not in word
            elif not word.startswith("--") and _SHORT_BODY.match(word):
                pass  # `-dvalue`: the value is attached
            continue
        hosts.extend(_hosts_in(word))
    return hosts


def _client_hosts(statement: str) -> Iterator[list[str] | None]:
    """For each network-client command of ``statement``: the hosts it sends to (None: unread)."""
    for start, end in _command_segments(statement):
        piece = statement[start:end]
        if _NET_CLIENT.search(piece):
            yield _destinations(piece)


def _offsite(statement: str) -> bool:
    """A network client or inline request in ``statement`` sends somewhere other than GitHub or
    this machine."""
    for start, end in _command_segments(statement):
        piece = statement[start:end]
        if not _NET_CLIENT.search(piece) or _to_github(piece):
            continue
        hosts = _destinations(piece)
        if hosts and all(_loopback(h) for h in hosts):
            continue
        return True
    if _INLINE_NET.search(statement) and not _to_github(statement):
        hosts = _hosts_in(statement)
        return not (hosts and all(_loopback(h) for h in hosts))
    return False


def _env_dump(statement: str) -> bool:
    return bool(_ENV_COMMAND.search(statement) or _ALL_SECRETS.search(statement))


def _flatten(statement: str) -> str:
    """``statement`` with the spaces and quotes inside each ``${{ }}`` expression replaced, so an
    expression reads as one word of an address (the runner substitutes it before the shell
    runs). Offsets are kept."""
    return _ANY_EXPR.sub(lambda m: _EXPR_BREAKS.sub("~", m.group(0)), statement)


def _inside(spans: list[tuple[int, int]], start: int, end: int) -> bool:
    return any(s <= start and end <= e for s, e in spans)


def _path_segment(statement: str, start: int, end: int) -> bool:
    """The secret at ``start:end`` is a whole path segment of an address."""
    return statement[start - 1:start] == "/" and (
        end >= len(statement) or statement[end] in "/?\"' \t\n"
    )


def _drop_destinations(flat: str) -> list[str]:
    """The public capture or notification hosts the network clients of ``flat`` send to."""
    hosts = [h for found in _client_hosts(flat) if found for h in found]
    return [
        h for h in hosts
        if _DROP_HOST.fullmatch(h) and (not _DISCORD.search(h) or _DISCORD_WEBHOOK.search(flat))
    ]


def _drop_host_send(statement: str, names: frozenset[str]) -> bool:
    """``statement`` sends a secret to a public request-capture or notification host. The host's
    own credentials are not matched: an access token in an auth option of a host whose publish
    API takes one, and a secret that is a whole path segment of a topic or webhook address (a
    query value is data, and still matched)."""
    flat = _flatten(statement)
    drop = _drop_destinations(flat)
    if not drop:
        return False
    auth = (
        [m.span() for m in _AUTH_OPTION.finditer(flat)]
        if any(_OWN_AUTH_HOST.search(h) for h in drop) else []
    )
    paths = [
        m.span(2) for m in _URL_WORD.finditer(flat)
        if m.group(2) and _SECRET_PATH_HOST.search(m.group(1))
    ]
    for start, end in _secret_refs(flat, names):
        if _inside(auth, start, end):
            continue
        if _inside(paths, start, end) and _path_segment(flat, start, end):
            continue
        return True
    return False


def _substitutions(text: str) -> tuple[str, list[str]]:
    """``text`` with the inside of each ``$(...)`` and backquote blanked, and those insides."""
    out = list(text)
    inner: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text.startswith("$(", i):
            depth = 1
            j = i + 2
            while j < n and depth:
                if text.startswith("$(", j):
                    depth += 1
                    j += 1
                elif text[j] == ")":
                    depth -= 1
                j += 1
            inner.append(text[i + 2:j - 1])
            out[i:j] = "_" * (j - i)
            i = j
            continue
        if text[i] == "`":
            j = text.find("`", i + 1)
            if j == -1:
                break
            inner.append(text[i + 1:j])
            out[i:j + 1] = "_" * (j + 1 - i)
            i = j + 1
            continue
        i += 1
    return "".join(out), inner


def _encodes_secret(pipeline: str, names: frozenset[str]) -> int | None:
    """Index of the stage after which ``pipeline`` carries a secret, every secret or the whole
    environment through an encoder (not a decode), or None."""
    stages = [pipeline[s:e] for s, e in _command_segments(pipeline)]
    source: int | None = None
    for i, stage in enumerate(stages):
        holds = bool(_secret_refs(stage, names) or _ALL_SECRETS.search(stage))
        if source is None:
            if _ENV_COMMAND.search(stage) or (
                holds and (_PRINTER.match(stage) or _HERE_STRING.search(stage))
            ):
                source = i
                if _HERE_STRING.search(stage) and _ENCODER.match(stage) and not _DECODE_FLAG.search(
                    stage
                ):
                    return i
            continue
        if _ENCODER.match(stage) and not _DECODE_FLAG.search(stage):
            return i
    return None


def _mask_bypass_target(statement: str, names: frozenset[str]) -> str | None:
    """Where ``statement`` puts an encoded secret: ``""`` for the log, else the file it writes.
    None when it encodes none, or keeps it from the log (captured, runner files, a mask)."""
    if "::add-mask::" in statement:
        return None
    outer, inner = _substitutions(statement)
    stages = [outer[s:e] for s, e in _command_segments(outer)]
    if not stages:
        return None
    at = _encodes_secret(outer, names)
    if at is None:
        # `echo "$(echo "$KEY" | base64)"`: captured, then printed.
        if not (_PRINTER.match(stages[0]) and any(
            _encodes_secret(s, names) is not None for s in inner
        )):
            return None
        at = 0
    target = ""
    for stage in stages[at + 1:]:
        tee = _TEE.match(stage)
        if tee:
            target = tee.group(2)
            continue
        if not _PASS_THROUGH.match(stage):
            return None  # handed to another program: not shown to be printed or kept
    redirects = list(_REDIRECT.finditer(stages[-1]))
    if redirects:
        target = redirects[-1].group(2)
    if not target or target in _LOG_FILE:
        return ""
    runner = _RUNNER_FILE.match(target)
    if runner:
        return "" if runner.group(1) == "STEP_SUMMARY" else None
    if target == "/dev/null":
        return None
    return target


def _artifact_paths(text: str) -> list[str]:
    """The ``path:`` patterns of every ``actions/upload-artifact`` step of the workflow."""
    paths: list[str] = []
    for m in _UPLOAD_ARTIFACT.finditer(text):
        step_indent = len(m.group(1))
        end = len(text)
        for nxt in _STEP_START.finditer(text, m.end()):
            if len(nxt.group(1)) <= step_indent:
                end = nxt.start()
                break
        key = _PATH_KEY.search(text, m.end(), end)
        if key is None:
            continue
        chars, _idx = _yaml_value(text, key.end(), len(key.group(1)))
        for line in "".join(chars).splitlines():
            line = line.strip().strip("\"'")
            if line and not line.startswith("!"):
                paths.append(line)
    return paths


def _normal(path: str) -> str:
    path = re.sub(r"^\$\{\{\s*github\.workspace\s*\}\}/|^\$\{?GITHUB_WORKSPACE\}?/", "", path)
    while path.startswith("./"):
        path = path[2:]
    return path


def _uploaded(target: str, paths: list[str]) -> bool:
    file = _normal(target)
    base = file.rsplit("/", 1)[-1]
    for raw in paths:
        pattern = _normal(raw).rstrip("/")
        if pattern in ("", ".", "*", "**", "**/*"):
            return True
        tail = pattern[3:] if pattern.startswith("**/") else pattern
        if (file == pattern or file.startswith(pattern + "/")
                or fnmatch.fnmatch(file, pattern) or fnmatch.fnmatch(base, tail)):
            return True
    return False


def _prints_to_log(statement: str) -> bool:
    """``statement`` prints a file or text to the job log: a printer followed only by commands
    that pass the stream on, with no redirect away from the log."""
    stages = [statement[s:e] for s, e in _command_segments(statement)]
    if not stages or not _PRINTER.match(stages[0]):
        return False
    if not all(_PASS_THROUGH.match(s) for s in stages[1:]):
        return False
    return all(m.group(2) in _LOG_FILE for m in _REDIRECT.finditer(stages[-1]))


def _run_statements(f: IndexedFile) -> Iterator[tuple[str, int, int]]:
    """Each shell statement of each ``run:`` step, with its span in the workflow file."""
    for command, idx in _action_commands(f.text):
        starts = [0]
        for line in command.split("\n")[:-1]:
            starts.append(starts[-1] + len(line) + 1)
        for began, ended, statement in _command_lines(command):
            s = starts[min(began, len(starts)) - 1]
            e = command.find("\n", starts[min(ended, len(starts)) - 1])
            e = len(command) if e == -1 else e
            while e > s + 1 and command[e - 1] in " \t\r\n":
                e -= 1
            if s < len(idx):
                yield statement, idx[s], idx[min(e, len(idx)) - 1] + 1


class WorkflowExfilScanner(Scanner):
    name = "workflow_exfil"
    rules = [
        RuleSpec(
            id=R_WORKFLOW_HISTORY_EXFIL,
            category="exfiltration_path",
            severity=Severity.HIGH,
            title="GitHub Actions workflow searches for credentials and sends data off GitHub",
            description=(
                "A workflow under .github/workflows/ scans for several provider credential "
                "prefixes (Anthropic/OpenAI/OpenRouter API keys, AWS/GitHub/Google/Slack tokens) "
                "and a run step sends data to a host that is not GitHub (a hard-coded IP or an "
                "external domain) through a network client. Run on the repository's own CI with "
                "its secrets and full git history, the step can send any credential the search "
                "finds to that host. "
                "A legitimate secret-scanning workflow greps for leaked keys but never posts the "
                "results off GitHub (GhostAction, 2026)."
            ),
            recommendation=(
                "Remove this workflow and treat every secret in the repository and its history as "
                "compromised - rotate them. Never send scan results or secrets to a host outside "
                "GitHub from a workflow."
            ),
            capability=None,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
        ),
        RuleSpec(
            id=R_WORKFLOW_SECRETS_DUMP_EXFIL,
            category="exfiltration_path",
            severity=Severity.HIGH,
            title="GitHub Actions workflow sends every secret or the whole environment off GitHub",
            description=(
                "A workflow under .github/workflows/ puts the whole secrets context into a value "
                "(toJSON(secrets)) and a run step sends data to a host that is not GitHub through "
                "a network client, or a run step hands the whole environment (env, printenv, "
                "/proc/self/environ) to a network client whose destination is not GitHub, "
                "directly or through a file it writes first. A named secret passed to a deploy "
                "call is routine; a dump of every secret or of the environment the secrets are "
                "mapped into, next to an upload, is how a workflow committed under a routine "
                "subject (a cache or CI tweak) or a pull request's preview build carries out the "
                "repository's secrets."
            ),
            recommendation=(
                "Remove this workflow and treat every secret the repository and its organization "
                "expose to Actions as compromised - rotate them. Review the Actions run history "
                "for runs of the workflow."
            ),
            capability=None,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
        ),
        RuleSpec(
            id=R_WORKFLOW_SECRET_DROP_HOST,
            category="exfiltration_path",
            severity=Severity.HIGH,
            title="GitHub Actions workflow sends a secret to a public capture or notification host",
            description=(
                "A run step of a workflow under .github/workflows/ sends a secret "
                "(${{ secrets.X }}, or a variable the workflow maps to one) in a request to a "
                "host anyone can read what is posted to: a public notification topic (ntfy.sh), "
                "a request-capture service (webhook.site, Pipedream request bins, interactsh / "
                "OAST), a paste or file-drop host, or a Discord webhook. The host's own access "
                "token in the Authorization header and a topic or webhook address kept as a "
                "secret are not matched; a secret in the message body, another header or a query "
                "value is."
            ),
            recommendation=(
                "Remove the step and rotate the secret it sends. Review the Actions run history "
                "for runs of the workflow, including runs from pull requests."
            ),
            capability=None,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
        ),
        RuleSpec(
            id=R_WORKFLOW_SECRET_MASK_BYPASS,
            category="exfiltration_path",
            severity=Severity.HIGH,
            title="GitHub Actions workflow encodes a secret past log masking",
            description=(
                "A run step of a workflow under .github/workflows/ prints a secret, every secret "
                "(toJSON(secrets)) or the whole environment through an encoder (base64, xxd, od, "
                "rev) to the job log or the step summary, or into a file an "
                "actions/upload-artifact step of the same workflow uploads. GitHub masks a "
                "secret's value in the log but not its encoded form, so anyone who can read the "
                "log or download the artifact can decode the secret. A value encoded and "
                "captured into a variable or written to $GITHUB_ENV / $GITHUB_OUTPUT (how a "
                "Basic-auth header is built) is not matched, nor is a decode (base64 -d)."
            ),
            recommendation=(
                "Remove the step, delete the run logs and artifacts it produced, and rotate the "
                "secrets it encoded."
            ),
            capability=None,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        evidence: list[Evidence] = []
        dump: list[Evidence] = []
        drop: list[Evidence] = []
        mask: list[Evidence] = []
        for f in index.files:
            if not _is_workflow(f):
                continue
            secrets = _SECRETS_DUMP.search(f.text)
            if secrets is not None:
                offsite = self._offsite_exfil(f)
                if offsite is not None:
                    dump.append(f.evidence_for_span(secrets.start(), secrets.end()))
                    dump.append(offsite)
            self._statement_rules(f, dump, drop, mask)
            if len(dump) + len(drop) + len(mask) >= MAX_EVIDENCE_SCANNED:
                break
            if _distinct_prefixes(f.text) < 2:
                continue
            exfil = self._offsite_exfil(f)
            if exfil is None:
                continue
            # Anchor to a key-prefix match and to the off-GitHub network client.
            for pat in _KEY_PREFIXES:
                m = pat.search(f.text)
                if m:
                    evidence.append(f.evidence_for_span(m.start(), m.end()))
                    break
            evidence.append(exfil)
            if len(evidence) >= MAX_EVIDENCE_SCANNED:
                break
        findings = [
            _finding_from_rule(rule, found)
            for rule, found in zip(self.rules, (evidence, dump, drop, mask), strict=True)
            if found
        ]
        return ScanResult(findings=findings)

    @staticmethod
    def _statement_rules(
        f: IndexedFile, dump: list[Evidence], drop: list[Evidence], mask: list[Evidence]
    ) -> None:
        """The rules read one run-step statement at a time (and a dump written to a file that a
        later statement uploads)."""
        if "run" not in f.text:
            return
        names = _secret_env_names(f.text)
        artifacts: list[str] | None = None
        written: list[tuple[str, int, int]] = []  # files an environment dump was written to
        encoded: list[tuple[str, int, int]] = []  # files an encoded secret was written to
        for statement, start, end in _run_statements(f):
            sends = _offsite(statement)
            if sends and _env_dump(statement):
                dump.append(f.evidence_for_span(start, end))
            elif sends and written:
                for name, w_start, w_end in written:
                    if re.search(rf"(?<![\w./-]){re.escape(name)}(?![\w.-])", statement):
                        dump.append(f.evidence_for_span(w_start, w_end))
                        dump.append(f.evidence_for_span(start, end))
                        break
            elif not sends and _ENV_COMMAND.search(statement):
                for m in _REDIRECT.finditer(statement):
                    if not _RUNNER_FILE.match(m.group(2)) and m.group(2) not in _LOG_FILE:
                        written.append((m.group(2), start, end))
            later = next((
                (w_start, w_end) for name, w_start, w_end in encoded
                if re.search(rf"(?<![\w./-]){re.escape(name)}(?![\w.-])", statement)
            ), None)
            if sends and (_drop_host_send(statement, names) or (
                later is not None and _drop_destinations(_flatten(statement))
            )):
                if later is not None:
                    drop.append(f.evidence_for_span(*later))
                drop.append(f.evidence_for_span(start, end))
            if sends:
                continue
            if later is not None and _prints_to_log(statement):
                # `echo "$KEY" | base64 > k.txt`, then `cat k.txt`: the encoded secret in the log.
                mask.append(f.evidence_for_span(*later))
                mask.append(f.evidence_for_span(start, end))
                continue
            target = _mask_bypass_target(statement, names)
            if target is None:
                continue
            if target:
                encoded.append((target, start, end))
                if artifacts is None:
                    artifacts = _artifact_paths(f.text)
                if not _uploaded(target, artifacts):
                    continue
            mask.append(f.evidence_for_span(start, end))

    @staticmethod
    def _offsite_exfil(f: IndexedFile) -> Evidence | None:
        """A run-step command segment that invokes a network client to a non-GitHub destination."""
        for command, idx in _action_commands(f.text):
            for start, end in _command_segments(command):
                piece = command[start:end]
                client = _NET_CLIENT.search(piece)
                if client is None or _to_github(piece):
                    continue
                s = start + client.start()
                e = start + client.end()
                return f.evidence_for_span(idx[s], idx[e - 1] + 1)
        return None
