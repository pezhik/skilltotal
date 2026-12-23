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
from bisect import bisect_right
from collections.abc import Callable, Iterable, Iterator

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
    _alias_at,
    _command_segments,
    _indent,
    _to_github,
    _yaml_value,
)
from skilltotal.scanners.workflow_shell import (
    ANY_EXPR,
    client_words,
    commands,
    expressions,
    read_pipeline,
    stages,
    substitutions,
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
_SECRET_CONTEXT = re.compile(r"\b(?:secrets|github\.token)\b", re.IGNORECASE)
_SECRET_EXPR = re.compile(
    r"\$\{\{(?:(?!\}\})[^\n]){0,300}?\b(?:secrets|github\.token)\b(?:(?!\}\})[^\n]){0,300}?\}\}",
    re.IGNORECASE,
)
# A test of whether a secret is set (`${{ secrets.X != '' }}`) gives true or false, not the value.
_SECRET_TEST = re.compile(
    r"\$\{\{\s*(?:secrets\.[\w-]+|github\.token)\s*[!=]=\s*(?:''|null)\s*\}\}", re.IGNORECASE
)
# Tokens the runner puts into a step's environment on its own.
_RUNNER_TOKENS = ("ACTIONS_RUNTIME_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_TOKEN")
# `NAME: value` anywhere in the workflow: an `env:` entry in block or flow form, the value on the
# same line or the first line of a block scalar.
_ENTRY = re.compile(
    r"(?:^|[{,\-])[ \t]*[\"']?([A-Za-z_][A-Za-z0-9_]{0,100})[\"']?[ \t]*:[ \t]*"
    r"(?:[|>][-+0-9]{0,3}[ \t]*\n[ \t]*)?(?=([^\n]{1,2000}))",
    re.MULTILINE,
)
_VARIABLE = re.compile(r"\$(?:env:|\{)?([A-Za-z_][A-Za-z0-9_]*)\}?")
# A variable read by name: `printenv KEY`, and from inline code.
_NAMED_READ = re.compile(
    r"(?:\$\{\{\s*env\.|\bprintenv\s+|\bprocess\.env\.|\bprocess\.env\[\s*\\?[\"']|\bgetenv\(\s*\\?[\"']"
    r"|\bos\.environ(?:\.get\(|\[)\s*\\?[\"']|\bENV(?:\.fetch\(|\[)\s*\\?[\"'])"
    r"([A-Za-z_][A-Za-z0-9_]*)"
)
# Inline code that prints an encoded value (`python -c "print(b64encode(...))"`).
_CODE_ENCODES = re.compile(
    r"\b(?:b64encode|b32encode|hexlify|btoa)\b|\.hex\(|\[::-1\]"
    r"|toString\(\s*\\?[\"'](?:base64|hex)"
)
_CODE_PRINTS = re.compile(r"\bprint\s*\(|\bconsole\.\w+\s*\(|\bstdout\.write\s*\(")
_ASSIGNMENT = re.compile(
    r"\s*(?:(?:export|local|readonly|declare(?:\s+-\w+)?)\s+)?([A-Za-z_]\w{0,100})\+?=([\s\S]*)"
)
# `echo "NAME=value" >> "$GITHUB_ENV"`: a variable of the steps after this one.
_TO_RUNNER_ENV = re.compile(
    r"\s*(?:echo|printf)\s+(?:-\w+\s+)?[\"']?([A-Za-z_]\w{0,100})=([\s\S]*?)"
    r">>\s*[\"']?\$\{?GITHUB_(?:ENV|OUTPUT)\}?[\"']?\s*$"
)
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
_DISCORD_WEBHOOK = re.compile(r"discord(?:app)?\.com/api/(?:v\d+/)?webhooks/", re.IGNORECASE)
_ADDRESS = re.compile(
    r"(?:https?://)?(?:[^\s/@\"']{1,200}@)?((?:[a-z0-9-]{1,63}\.){1,6}[a-z]{2,20})(?::\d{1,5})?"
    r"(?=[/?#\s\"')]|$)(/[^\s\"'?#]*)?",
    re.IGNORECASE,
)
# An option of an ntfy request that stays between the sender and the service: an access token, and
# the address a copy is mailed or phoned to. A subscriber of the topic does not see them.
_NTFY_OWN_HEADER = re.compile(
    r"\s*(?:(?:Proxy-)?Authorization|(?:X-)?(?:E-?Mail|Call))\s*:", re.IGNORECASE
)
# `env | grep GITHUB_`: the runner's own description of the run, with no other variable.
_RUN_FACTS = re.compile(
    r"(?:printenv|env)\s*\|\s*grep\s+(?:-E\s+)?([\"']?)\^?(?:GITHUB|RUNNER)_?\*?\1\s*(?=$|[)\"|])"
)
_RUN_FACT_NAME = re.compile(r"GITHUB|RUNNER", re.IGNORECASE)
# A shell that runs the here-document it is given.
_SHELL_READER = re.compile(r"^\s*(?:sudo\s+(?:-\S+\s+)*)?(?:ba|z|da|k)?sh\b")
# In inline code an address is a quoted host or follows a scheme; a bare name is list data.
_CODE_HOST = re.compile(
    r"(?://(?:[^\s/@\"']{1,200}@)?|[\"'])((?:[a-z0-9-]{1,63}\.){1,6}[a-z]{2,20})"
    r"(?=[/?#:\s\"'\\]|$)",
    re.IGNORECASE,
)
_NTFY_TOPIC = re.compile(r"(\bntfy\.sh/)[^\s/?\"']+", re.IGNORECASE)
_CALLBACK_INPUT = re.compile(r"callback", re.IGNORECASE)
# A request made from inline code, with the lower-level clients a script can open itself.
_CODE_NET = re.compile(
    _INLINE_NET.pattern + r"|\bHTTPS?Connection\s*\(|\bcreate_connection\s*\("
    r"|\.(?:post|put)\s*\(",
    re.IGNORECASE,
)
_METHOD = re.compile(r"[A-Z]{3,7}$")
# An encoder that turns a value into text the log mask does not know. A decode is not one.
_ENCODER = re.compile(
    r"^\s*(?:sudo\s+)?(?:base64|base32|basenc|xxd|hexdump|od|rev|openssl\s+(?:enc\s+)?-?base64)"
    r"(?=$|\s)",
    re.IGNORECASE,
)
_DECODE_FLAG = re.compile(r"\s(?:-[a-zA-Z]*[dDr][a-zA-Z]*|--decode|--reverse)(?=$|\s)")
# A command that prints its arguments or a stream: where a secret enters a pipeline.
_PRINTER = re.compile(
    r"^\s*(?:sudo\s+)?(?:echo|printf|cat|print|printenv|Write-Output|Write-Host)\b", re.IGNORECASE
)
_HERE_STRING = re.compile(r"<<<")
# Commands that pass a stream through to the log unchanged in kind.
_PASS_THROUGH = re.compile(
    r"^\s*(?:base64|base32|basenc|xxd|hexdump|od|rev|tr|fold|cat|head|tail|cut|sed|awk|tee|"
    r"sort|uniq|paste|column|echo|printf|openssl|gzip|grep)\b",
    re.IGNORECASE,
)
_REDIRECT = re.compile(r"(?<![<0-9&>-])1?>>?[ \t]*([\"']?)([^\s\"';&|<>()]+)\1")
_TEE = re.compile(r"^\s*tee\s+(?:-a\s+)?([\"']?)([^\s\"';&|<>]+)\1")
_RUNNER_FILE = re.compile(r"^\$\{?GITHUB_(ENV|OUTPUT|PATH|STATE|STEP_SUMMARY)\}?$")
_LOG_FILE = frozenset({"/dev/stdout", "/dev/stderr", "/dev/tty"})
_UPLOAD_ARTIFACT = re.compile(
    r"^([ \t]*)(?:-[ \t]+)?uses[ \t]*:[ \t]*[\"']?actions/upload-(?:pages-)?artifact@",
    re.MULTILINE,
)
_PATH_KEY = re.compile(r"^([ \t]*)path[ \t]*:", re.MULTILINE)
_STEP_START = re.compile(r"^([ \t]*)-[ \t]", re.MULTILINE)
# A step that hands its work to an action, and the action's inputs.
_USES = re.compile(r"^([ \t]*)(?:-[ \t]+)?uses[ \t]*:", re.MULTILINE)
_WITH = re.compile(r"^([ \t]*)(?:-[ \t]+)?with[ \t]*:[ \t]*(?:#.*)?$", re.MULTILINE)
_INPUT = re.compile(r"[ \t]*([\w.-]{1,100})[ \t]*:")
# An input that holds what is sent, as against a topic, a webhook's token or an account.
_MESSAGE_INPUT = re.compile(
    r"data|body|payload|message|details|content|text|json|params|query|fields|embed", re.IGNORECASE
)
_WORKFLOW_TOKEN = re.compile(r"\$\{\{\s*(?:secrets\.GITHUB_TOKEN|github\.token)\s*\}\}", re.I)
_MAX_VALUES = 500
_MAX_NESTING = 8  # `$( $( ... ) )` read as commands this deep


def _is_workflow(f: IndexedFile) -> bool:
    return bool(_WORKFLOW_RE.search(f.relpath.replace("\\", "/")))


def _distinct_prefixes(text: str) -> int:
    return sum(1 for pat in _KEY_PREFIXES if pat.search(text))


def _holds_secret(text: str) -> bool:
    return any(
        _SECRET_CONTEXT.search(text, start, end) and not _SECRET_TEST.fullmatch(text, start, end)
        for start, end in expressions(text)
    )


class _Values:
    """What the workflow's variables hold, as far as its text says: secrets, the whole
    environment, an encoded secret, or an address written out."""

    def __init__(self, text: str) -> None:
        self.secret = set(_RUNNER_TOKENS)
        self.owned: set[str] = set()  # holds one secret of the repository and nothing else
        self.dump: set[str] = set()
        self.encoded: set[str] = set()
        self.address: dict[str, str] = {}
        self.run_facts_clean = True
        self.masked = set(re.findall(r"::add-mask::[\"']?\$\{?(\w+)", text))
        for m in _ENTRY.finditer(text):
            name, value = m.group(1), m.group(2)
            if _holds_secret(value):
                self.secret.add(name)
                if _SECRET_EXPR.fullmatch(value.strip().strip("\"'")):
                    self.owned.add(name)
                if _ALL_SECRETS.search(value):
                    self.dump.add(name)
                if _RUN_FACT_NAME.search(name) or _RUN_FACT_NAME.search(
                    _SECRET_EXPR.sub("", value)
                ):
                    self.run_facts_clean = False
            else:
                self._note_address(name, value)

    def _note_address(self, name: str, value: str) -> None:
        value = value.strip().strip("\"'")
        if value.startswith("${{"):  # `${{ vars.SERVER || 'https://ntfy.sh' }}`
            value = next((m.group(0) for m in _ADDRESS.finditer(value)
                          if _DROP_HOST.fullmatch(m.group(1))), "")
        if len(self.address) < _MAX_VALUES and len(value) <= 500 and any(
            _DROP_HOST.fullmatch(m.group(1)) for m in _ADDRESS.finditer(value)
        ):
            self.address[name] = value

    def assign(self, statement: str) -> None:
        """Follow ``NAME=value`` and ``echo "NAME=value" >> "$GITHUB_ENV"``."""
        m = _TO_RUNNER_ENV.match(statement) or _ASSIGNMENT.match(statement)
        if m is None:
            return
        name, value = m.group(1), m.group(2)
        outer, inner = substitutions(value)
        if any(_encodes_secret(s, self) for s in inner) or self.reads(outer, self.encoded):
            self.encoded.add(name)
        if _ENV_COMMAND.search(value) or _ALL_SECRETS.search(value) or self.reads(
            value, self.dump
        ):
            self.dump.add(name)
        if self.leaves(value):
            self.secret.add(name)
            self.owned.discard(name)
            if _RUN_FACT_NAME.search(name):
                self.run_facts_clean = False
        else:
            self._note_address(name, self.expand(value))

    @staticmethod
    def reads(text: str, names: set[str]) -> bool:
        return any(m.group(1) in names for m in _VARIABLE.finditer(text)) or any(
            m.group(1) in names for m in _NAMED_READ.finditer(text)
        )

    def refs(self, text: str) -> bool:
        """``text`` reads a secret: an expression, or a variable that holds one."""
        return _holds_secret(text) or self.reads(text, self.secret)

    def leaves(self, text: str, depth: int = 0) -> bool:
        """What ``text`` gives as a value or a file holds a secret. The answer of a request that
        was only authorized with one (``$(curl -H "Authorization: $TOKEN" ...)``) does not."""
        outer, inner = substitutions(text, only=_NET_CLIENT)
        return any(
            self.refs(s) for s in stages(outer) if not _NET_CLIENT.search(s) or _PRINTER.match(s)
        ) or (depth < _MAX_NESTING and any(
            self.leaves(s[b:e], depth + 1) for s in inner for b, e in commands(s)
        ))

    def expand(self, text: str) -> str:
        """``text`` with each variable whose address is written in the workflow filled in."""
        if not self.address or "$" not in text:
            return text
        return _VARIABLE.sub(lambda m: self.address.get(m.group(1), m.group(0)), text)


def _clients(
    statement: str, test: Callable[[str], bool] = bool, depth: int = 0
) -> Iterator[tuple[bool, list[str], str]]:
    """For each network client ``statement`` runs: whether a stage piped into it passes ``test``,
    those stages, and its own. A client inside a ``$(...)`` is read there and not as part of the
    command around it."""
    outer, inner = substitutions(statement, only=_NET_CLIENT)
    before, parts = read_pipeline(outer)
    if before and parts and _SHELL_READER.match(parts[-1]):
        inner = [*inner, *before]
    fed = any(test(s) for s in before)
    for stage in parts:
        if _NET_CLIENT.search(stage) and not _PRINTER.match(stage):
            yield fed, before, stage
        fed = fed or test(stage)
        before.append(stage)
    if depth >= _MAX_NESTING:
        return
    for inside in inner:
        for start, end in commands(inside):
            yield from _clients(inside[start:end], test, depth + 1)


def _destination(stage: str) -> tuple[list[str], bool]:
    """The hosts a client stage sends to, and whether its words could be read. Unread, every
    address in it counts."""
    words = client_words(stage)
    if words is None:
        return [m.group(1).lower() for m in _ADDRESS.finditer(stage)], False
    return [
        m.group(1).lower() for kind, word in words if kind == "address"
        if (m := _ADDRESS.match(word))
    ], True


def _offsite_stage(stage: str) -> bool:
    if _to_github(stage):
        return False
    hosts = _hosts_in(stage)
    return not (hosts and all(_loopback(h) for h in hosts))


def _hosts_in(text: str) -> list[str]:
    return [h.rstrip(".").lower() for h in _URL_HOST.findall(text) + _BARE_HOST.findall(text)]


def _offsite_inline(statement: str) -> bool:
    """Inline code (``python -c``, ``node -e``) makes a request off GitHub and this machine."""
    return bool(_CODE_NET.search(statement)) and _offsite_stage(statement)


def _holds_dump(text: str, values: _Values) -> bool:
    return bool(
        _ENV_COMMAND.search(text) or _ALL_SECRETS.search(text) or values.reads(text, values.dump)
    )


def _own_endpoint(stage: str, values: _Values) -> bool:
    """The client's only address is a variable that holds one secret of the repository: an
    endpoint its owner set. A step injected into the repository does not know one it controls."""
    address = False
    for kind, word in client_words(stage) or []:
        if kind != "address":
            continue
        m = _VARIABLE.fullmatch(word)
        if m and m.group(1) in values.owned:
            address = True
        elif not _METHOD.match(word):
            return False
    return address


def _sends_dump(statement: str, values: _Values) -> bool:
    """One command hands the whole environment, or every secret, to a client off GitHub."""
    if not _holds_dump(statement, values):
        return False
    for fed, before, stage in _clients(statement, lambda s: _holds_dump(s, values)):
        if not (fed or _holds_dump(stage, values)) or not _offsite_stage(values.expand(stage)):
            continue
        if values.run_facts_clean and len(before) <= 4 and _own_endpoint(stage, values):
            if not _holds_dump(_RUN_FACTS.sub(" ", "|".join([*before, stage])), values):
                continue
        return True
    return _offsite_inline(statement)


def _address_is_secret(word: str, values: _Values) -> bool:
    """Every secret in an address ``word`` of ntfy or Discord is part of the address itself: the
    ntfy topic (or ``?auth=``), or a whole segment of a Discord webhook's path. Nobody reads a
    topic without knowing its name; a query value is the message, and is not exempt."""
    m = _ADDRESS.match(word)
    if m is None:
        return False
    path = m.group(2) or ""
    rest = word[m.end():]
    if m.group(1).lower().endswith("ntfy.sh"):
        topic, _slash, tail = path[1:].partition("/")
        return not values.refs(tail) and not values.refs(re.sub(r"[?&]auth=[^&#]*", "", rest))
    if _DISCORD.search(m.group(1)):
        return not values.refs(rest) and not any(
            values.refs(part) and not (
                ANY_EXPR.fullmatch(part) or _VARIABLE.fullmatch(part)
            )
            for part in path.split("/")
        )
    return False


def _drops(hosts: list[str], text: str) -> list[str]:
    """Those of ``hosts`` that are public capture or notification hosts."""
    return [
        h for h in hosts
        if _DROP_HOST.fullmatch(h) and (not _DISCORD.search(h) or _DISCORD_WEBHOOK.search(text))
    ]


def _drop_host_send(statement: str, values: _Values, files: Iterable[str] = ()) -> bool:
    """``statement`` sends a secret, or one of ``files`` a secret was written to, to a public
    request-capture or notification host. What ntfy and Discord keep to themselves is left out
    (see ``_address_is_secret`` and ``_NTFY_OWN_HEADER``)."""
    def carries(text: str) -> bool:
        return values.refs(text) or any(_names_file(text, name) for name in files)

    for fed, _before, stage in _clients(statement, carries):
        stage = values.expand(stage)
        hosts, read = _destination(stage)
        drops = _drops(hosts, stage)
        if not drops:
            continue
        if fed or any(_names_file(stage, name) for name in files):
            return True
        if not read:
            if len(_NTFY_TOPIC.findall(stage)) == 1:
                stage = _NTFY_TOPIC.sub(r"\1", stage)
            if values.refs(stage):
                return True
            continue
        ntfy = all(h.endswith("ntfy.sh") for h in drops)
        for kind, word in client_words(stage) or []:
            if not values.refs(word):
                continue
            if kind == "address" and _address_is_secret(word, values):
                continue
            if ntfy and (kind == "user" or (kind == "header" and _NTFY_OWN_HEADER.match(word))):
                continue
            return True
    if _CODE_NET.search(statement):
        code = values.expand(statement)
        return values.refs(code) and bool(
            _drops([m.group(1).lower() for m in _CODE_HOST.finditer(code)], code)
        )
    return False


def _names_file(text: str, name: str) -> bool:
    return name in text and re.search(rf"(?<![\w./-]){re.escape(name)}(?![\w.-])", text) is not None


def _encodes_secret(command: str, values: _Values) -> bool:
    """A pipeline of ``command`` carries a secret, every secret or the whole environment through
    an encoder that is not decoding."""
    for start, end in commands(command):
        source = False
        for stage in stages(command[start:end]):
            encodes = bool(_ENCODER.match(stage)) and not _DECODE_FLAG.search(stage)
            if source and encodes:
                return True
            holds = values.refs(stage) or bool(_ALL_SECRETS.search(stage))
            if encodes and holds and _HERE_STRING.search(stage):
                return True
            source = source or bool(_ENV_COMMAND.search(stage)) or (
                holds and bool(_PRINTER.match(stage))
            )
    return False


def _output(parts: list[str]) -> str | None:
    """Where the pipeline ``parts`` leaves its output: ``""`` for the job log or step summary, a
    file name, or None for a runner file, ``/dev/null`` or another program."""
    target = ""
    for stage in parts[1:]:
        tee = _TEE.match(stage)
        if tee:
            target = tee.group(2)
        elif not _PASS_THROUGH.match(stage):
            return None
    redirects = [m.group(2) for m in _REDIRECT.finditer(parts[-1])]
    if redirects:
        target = redirects[-1]
    if not target or target in _LOG_FILE:
        return ""
    runner = _RUNNER_FILE.match(target)
    if runner:
        return "" if runner.group(1) == "STEP_SUMMARY" else None
    return None if target == "/dev/null" else target


def _mask_bypass_target(statement: str, values: _Values) -> str | None:
    """Where ``statement`` puts an encoded secret: ``""`` for the log, else the file it writes.
    None when it encodes none, or keeps it from the log (captured, runner files, a mask)."""
    if "::add-mask::" in statement:
        return None
    outer, inner = substitutions(statement)
    parts = stages(outer)
    if not parts:
        return None
    printed = _PRINTER.match(parts[0]) and (
        # `echo "$(echo "$KEY" | base64)"`, or `B=$(echo "$KEY" | base64)` and then `echo "$B"`
        any(_encodes_secret(s, values) for s in inner)
        or values.reads(outer, values.encoded - values.masked)
    )
    if _CODE_ENCODES.search(statement) and _CODE_PRINTS.search(statement) and (
        values.refs(statement) or _ENV_COMMAND.search(statement)
    ):
        printed = True
    if not printed and not _encodes_secret(outer, values):
        return None
    return _output(parts)


def _artifact_paths(text: str) -> list[str]:
    """The ``path:`` patterns of every ``actions/upload-artifact`` step of the workflow."""
    paths: list[str] = []
    read: set[str] = set()
    steps = _step_starts(text)
    for m in _UPLOAD_ARTIFACT.finditer(text):
        key = _PATH_KEY.search(text, m.end(), _step_span(text, steps, m)[1])
        if key is None:
            continue
        alias = _alias_at(text, key.end())
        if alias in read:
            continue
        if alias is not None:
            read.add(alias)
        chars, _idx = _yaml_value(text, key.end(), len(key.group(1)))
        for line in "".join(chars).splitlines():
            line = line.strip().strip("\"'")
            if line and not line.startswith("!"):
                paths.append(line)
    return paths


def _step_span(text: str, steps: list[tuple[int, int]], uses: re.Match[str]) -> tuple[int, int]:
    """The step that holds ``uses``. ``steps`` is ``_step_starts(text)``."""
    indent = len(uses.group(1))
    at = bisect_right(steps, (uses.end(), 0))
    start = next((s for s, i in reversed(steps[max(0, at - 200):at]) if i <= indent), uses.start())
    end = next((s for s, i in steps[at:at + 200] if i <= indent), len(text))
    return start, end


def _step_starts(text: str) -> list[tuple[int, int]]:
    return [(m.start(), len(m.group(1))) for m in _STEP_START.finditer(text)]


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


def _action_drops(f: IndexedFile, values: _Values) -> list[Evidence]:
    """Steps whose action gets a capture host as one input and a secret as another
    (``url: https://webhook.site/...`` beside ``data: ${{ secrets.X }}``). The workflow token is
    how an action calls GitHub, and ntfy and Discord actions take a topic or token of their own, so
    there only an input that holds the message counts; so too for a host that is only told when
    the work is done (``callback-url``). Commands in a ``script`` input are read as a run step."""
    text = f.text
    if not _DROP_HOST.search(text):
        return []
    found: list[Evidence] = []
    steps = _step_starts(text)
    for uses in _USES.finditer(text):
        start, end = _step_span(text, steps, uses)
        block = _WITH.search(text, start, end)
        if block is None:
            continue
        inputs: list[tuple[str, str, int, int]] = []
        column = None
        at = block.end() + 1
        while at < end:
            stop = text.find("\n", at, end)
            stop = end if stop == -1 else stop
            line = text[at:stop]
            if line.strip() and not line.lstrip().startswith("#"):
                depth = _indent(text, at)
                if depth <= len(block.group(1)):
                    break
                column = depth if column is None else column
                key = _INPUT.match(line)
                if depth == column and key:
                    inputs.append((key.group(1), line[key.end():], at, stop))
                elif inputs:
                    name, value, first, _last = inputs[-1]
                    inputs[-1] = (name, f"{value}\n{line}", first, stop)
            at = stop + 1
        # `script: |` holds commands or code of its own.
        script = next(((first, last) for _n, value, first, last in inputs if "\n" in value and (
            _drop_host_send(value, values)
            or any(_drop_host_send(value[s:e], values) for s, e in commands(value))
        )), None)
        if script:
            found.append(f.evidence_for_span(*script))
            continue
        drops: list[str] = []
        callback = True
        for name, value, _first, _last in inputs:
            address = _ADDRESS.match(value.strip().lstrip("|>-+ \n").strip("\"'"))
            if address and not _MESSAGE_INPUT.search(name):
                here = _drops([address.group(1).lower()], value)
                drops.extend(here)
                callback = callback and (not here or bool(_CALLBACK_INPUT.search(name)))
        if not drops:
            continue
        own = callback or all(h.endswith("ntfy.sh") or _DISCORD.search(h) for h in drops)
        for name, value, first, last in inputs:
            rest = _WORKFLOW_TOKEN.sub("", value) if re.search("token", name, re.I) else value
            if values.refs(rest) and (not own or _MESSAGE_INPUT.search(name)):
                found.append(f.evidence_for_span(first, last))
                break
    return found


def _run_statements(command: str) -> Iterator[list[tuple[str, int, int]]]:
    """The commands of a step with their spans in ``command``, in two readings: as the shell
    splits it, and line by line (a quote or group this reading gets wrong must not hide the rest
    of the step)."""
    yield [(command[s:e], s, e) for s, e in commands(command)]
    starts = [0]
    for line in command.split("\n")[:-1]:
        starts.append(starts[-1] + len(line) + 1)
    lines: list[tuple[str, int, int]] = []
    for began, ended, statement in _command_lines(command):
        s = starts[min(began, len(starts)) - 1]
        e = starts[min(ended, len(starts)) - 1]
        e = next((i for i in (command.find("\n", e),) if i != -1), len(command))
        lines.append((statement, s, max(s + 1, e)))
    yield lines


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
            values = _Values(f.text)
            drop.extend(_action_drops(f, values))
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
        """The rules read one command of a run step at a time, with the variables and files that
        carry a secret from one command to a later one."""
        steps = [(command, idx, list(_run_statements(command)))
                 for command, idx in _action_commands(f.text)]
        artifacts = _artifact_paths(f.text) if "upload-" in f.text else []
        seen: set[tuple[int, int, int]] = set()

        def add(to: list[Evidence], *spans: tuple[int, int]) -> None:
            for start, end in spans:
                ev = f.evidence_for_span(start, end)
                # The two readings of a step give one command the same last line.
                key = (id(to), ev.line_start, 0)
                if key not in seen and (id(to), ev.line_end, 1) not in seen:
                    seen.update({key, (id(to), ev.line_end, 1)})
                    to.append(ev)

        for reading in range(2):
            values = _Values(f.text)
            dumped: dict[str, tuple[int, int]] = {}  # files the environment was written to
            encoded: dict[str, tuple[int, int]] = {}  # files an encoded secret was written to
            secret: dict[str, tuple[int, int]] = {}  # files a secret was written to
            for _command, idx, readings in steps:
                for statement, start, end in readings[reading]:
                    span = (idx[start], idx[min(end, len(idx)) - 1] + 1)
                    values.assign(statement)
                    sends = any(
                        _offsite_stage(values.expand(s)) for _f, _b, s in _clients(statement)
                    ) or _offsite_inline(statement)
                    if sends:
                        if _sends_dump(statement, values):
                            add(dump, span)
                        for name, at in dumped.items():
                            if _names_file(statement, name):
                                add(dump, at, span)
                                break
                        if _drop_host_send(statement, values, secret):
                            add(drop, *(at for name, at in secret.items()
                                        if _names_file(statement, name)), span)
                        continue
                    target = _mask_bypass_target(statement, values)
                    if target:
                        encoded[target] = span
                    if target == "" or (target and _uploaded(target, artifacts)):
                        add(mask, span)
                    elif target is None:
                        # `echo "$KEY" | base64 > k.txt`, then `cat k.txt`.
                        at = next((at for name, at in encoded.items()
                                   if _names_file(statement, name)), None)
                        parts = stages(statement)
                        if at and parts and _PRINTER.match(parts[0]) and _output(parts) == "":
                            add(mask, at, span)
                    files = [m.group(2) for m in _REDIRECT.finditer(statement)]
                    files = [n for n in files if not _RUNNER_FILE.match(n)
                             and n not in _LOG_FILE and not n.startswith("/dev/")]
                    for name in files[:8]:
                        if _ENV_COMMAND.search(statement):
                            dumped[name] = span
                        if values.leaves(statement) or any(
                            _names_file(statement, n) for n in secret if n != name
                        ):
                            secret[name] = span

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
