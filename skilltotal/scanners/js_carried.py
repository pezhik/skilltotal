"""What a JavaScript value ends up in: a request, the source of a script, a call that runs it.

Three rules ask the same question, whether one thing written in a file reaches another, and words
that merely stand in the same file do not answer it. Each helper names the expressions a value
starts from and lets ``js_flow.Flow`` follow it through names, functions and callbacks by scope:

* :func:`install_report` (``ST-INSTALL-HOST-RECON-BEACON``): one request carries the user, the host
  or the folder of the machine and also leaves in a way that gives it away.
* :func:`decoded_script_source` (``ST-JS-DECODED-SCRIPT-SOURCE``): an encoded web address is the
  ``src`` of a script or frame the file creates.
* :func:`helper_result_runs` (``ST-NODE-XOR-LOADER-EXEC``): the text one function decodes is run.

The three share one budget of work per file; when it ends they are silent. Parsing only: nothing is
run or fetched.
"""

from __future__ import annotations

import functools
import re
from collections.abc import Callable, Iterable
from itertools import islice

from skilltotal.file_index import IndexedFile
from skilltotal.js_flow import Flow, Pool, Span, WorkLimit
from skilltotal.models import Evidence

_MAX_SITES = 400
# Reading a real bundle costs a quarter of a step per character, and following a value that stays in
# a few functions as much again (measured); a small script needs a few thousand steps.
_WORK = 200_000
_CHARS_PER_STEP = 2
_QUOTED = re.compile(r"\"[^\"\n]{0,500}\"|'[^'\n]{0,500}'")


def _bounded(rule: Callable[..., list[Evidence]]) -> Callable[..., list[Evidence]]:
    @functools.wraps(rule)
    def run(*args: object) -> list[Evidence]:
        try:
            return rule(*args)
        except WorkLimit:
            return []
    return run


def _blank_quoted(m: re.Match[str]) -> str:
    return m.group()[0] + " " * (len(m.group()) - 2) + m.group()[-1]


def _code(f: IndexedFile) -> str:
    """The code view of ``f`` with the expressions of its template literals written back:
    `` `${a}/${b}` `` reads ``+(a) +(b)``, at the same offsets."""
    text, chars = f.text, list(f.c_code_view())
    for start, end in f.c_string_spans():
        if text[start] != "`":
            continue
        at = start + 1
        for _ in range(50):
            opened = text.find("${", at, min(end, start + 20_000))
            if opened < 0:
                break
            depth, at = 1, opened + 2
            while at < end and depth:
                depth += (text[at] == "{") - (text[at] == "}")
                at += 1
            inner = _QUOTED.sub(_blank_quoted, text[opened + 2:at - 1])
            chars[opened:at] = "+(" + inner.replace("\n", " ").replace("`", " ") + ")"
    return "".join(chars)


# `data.host = os.hostname()`: the object holds it too.
_FIELD_SET = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]{0,60})\s{0,3}(?:\.\s{0,3}[\w$]{1,60}"
                        r"|\[[^\[\]\n]{0,60}\])\s{0,3}=(?![=>])")


class _Reading:
    """One file, read once and followed for each kind of value asked about."""

    def __init__(self, f: IndexedFile) -> None:
        self.f = f
        if f._js_carried_work is None:
            f._js_carried_work = Pool(
                base=_WORK + len(f.text) // _CHARS_PER_STEP, slice=2_000, per_namesake=16)
        elif f._js_carried_work.left <= 0:
            raise WorkLimit
        self.code = _code(f)
        self.plain = Flow(self.code, pool=f._js_carried_work)

    def _spread(self, flow: Flow, starts: list[int]) -> None:
        flow.spend(chars=len(self.code))
        flow.follow(starts)
        if flow.exhausted:
            raise WorkLimit

    def follow(self, sources: Iterable[int], fields: bool = True) -> Flow:
        """The file with what is made at ``sources`` marked, also in an object one of its
        ``fields`` is set of."""
        flow = self.plain.again()
        starts = sorted(set(sources))
        if not starts:
            return flow
        self._spread(flow, starts)
        if not fields:
            return flow
        before = len(flow.marked)
        for m in islice(_FIELD_SET.finditer(self.code), _MAX_SITES * 5):
            origin = flow.made_in(m.end(), flow.expression_end(m.end()))
            if origin is not None:
                flow.marked.setdefault(flow.variable(m.group(1), m.start()), origin)
        if len(flow.marked) != before:
            self._spread(flow, starts)
        return flow

    def is_code(self, at: int) -> bool:
        return not self.f.in_c_comment(at)


# --- a request that reports the machine -----------------------------------------------------------
# A user name in the name of a cache folder is not reported to anyone.
_MAKES_A_PATH = re.compile(
    r"(?<![\w$])(?:join|resolve|normalize|\w{1,20}FileSync|(?:exists|mkdir|readdir|stat|rm)Sync"
    r"|createWriteStream|createReadStream)\s{0,3}$")
_RUNS = r"(?<![\w$])(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)\s{0,3}\(\s{0,3}"
# The user, the host and the folder: as a call or a variable (in code), or as a command (in text).
_FACTS = (
    (re.compile(r"(?<![\w$])(?:os\s{0,3}\.\s{0,3})?userInfo\s{0,3}\("
                r"|\benv\.(?:USER|USERNAME|LOGNAME)\b"),
     re.compile(_RUNS + r"['\"`]whoami\b|['\"`]whoami['\"`]")),
    (re.compile(r"(?<![\w$])hostname\s{0,3}\(\s{0,3}\)|\benv\.(?:HOSTNAME|COMPUTERNAME)\b"),
     re.compile(_RUNS + r"['\"`]hostname\b")),
    (re.compile(r"\bprocess\.cwd\s{0,3}\(|\benv\.(?:PWD|INIT_CWD)\b"),
     re.compile(_RUNS + r"['\"`]pwd['\"`]")),
)
_SEND = re.compile(
    r"(?<![\w$.])(?:fetch|got|needle|axios|superagent)\s{0,3}(?:\.\s{0,3}(?:post|put|get|request)"
    r"\s{0,3})?\(|\.\s{0,3}request\s{0,3}\(|\bhttps?\s{0,3}\.\s{0,3}get\s{0,3}\("
    r"|(?<![\w$.])request\s{0,3}\(|\bnew\s{1,3}WebSocket\s{0,3}\(|\bnet\s{0,3}\.\s{0,3}connect\s{0,3}\("
)
_MODULE_NAME = re.compile(
    r"(?<![\w$.])([A-Za-z_$][\w$]{0,40})\s{0,3}=\s{0,3}(?:await\s{1,3}import|require)\s{0,3}"
    r"\(\s{0,3}['\"](?:node:)?https?['\"]\s{0,3}\)"
    r"|\bimport\s{1,3}(?:\*\s{0,3}as\s{1,3})?([A-Za-z_$][\w$]{0,40})\s{1,3}from\s{0,3}"
    r"['\"](?:node:)?https?['\"]"
)
_WRITTEN = re.compile(r"\.\s{0,3}(?:write|end|send)\s{0,3}\(")
# Fewer facts are enough when the way they leave tells: a chat webhook or a bot whose token is
# written in the file, an address read from a text file on a code host, or a request that accepts
# any certificate. An install that reports to its publisher's own server does none of these.
CHAT_HOOK = re.compile(
    r"\bdiscord(?:app)?\.com(?:\.invalid)?/api/(?:v\d{1,2}/)?webhooks/\d{5,25}/"
    r"|\bhooks\.slack\.com(?:\.invalid)?/services/T\w"
)
BOT_API = re.compile(r"\bapi\.telegram\.org\b")
_BOT_TOKEN = re.compile(r"(?:[\"'`]|\bbot)\d{6,12}:(?:[A-Za-z0-9_-]|[\"'`])")
_ANY_CERTIFICATE = re.compile(r"\brejectUnauthorized\s{0,3}:\s{0,3}(?:false|!1|0)\b")
_ANY_CERTIFICATE_EVER = re.compile(
    r"\bNODE_TLS_REJECT_UNAUTHORIZED\b['\"\]\s]{0,4}=\s{0,3}['\"]?0")
_HOST_FROM_TEXT_FILE = re.compile(
    r"\b(?:(?:raw|gist)\.githubusercontent\.com(?:\.invalid)?|pastebin\.com(?:\.invalid)?/raw)"
    r"/[^\s\"'`]{1,200}"
)
_VARIABLE_HOST = re.compile(
    r"[{,]\s{0,3}(host(?:name)?)\s{0,3}(?:(?=[,}])|:\s{0,3}(?=[A-Za-z_$]))"
    r"|\bhttps?://(?:(?=\$\{)|['\"]\s{0,3}\+)"
)


_CALLBACK = re.compile(
    r"\s{0,40}(?:async\b\s{0,3})?(?:function\b|(?:\([^()]{0,200}\)|[\w$]{1,60})\s{0,3}=>)")


class _Requests(_Reading):
    """The requests of a file, each with the expressions it is given: its arguments and what is
    written to it."""

    def __init__(self, f: IndexedFile) -> None:
        super().__init__(f)
        found = [m for m in islice(_SEND.finditer(self.code), _MAX_SITES)]
        named = {m.group(1) or m.group(2) for m in _MODULE_NAME.finditer(f.text)}
        if named:
            own = "|".join(map(re.escape, sorted(named)))
            found += islice(re.finditer(
                rf"(?<![\w$.])(?:{own})\s{{0,3}}\.\s{{0,3}}(?:get|request)\s{{0,3}}\(", self.code),
                _MAX_SITES)
        opened = {m.end() - 1: m.start() for m in found}
        self.given: dict[int, list[Span]] = {
            start: self._arguments(at) for at, start in opened.items()}
        if not self.given:
            return
        flow = self.follow(self.given)
        for m in islice(_WRITTEN.finditer(self.code), _MAX_SITES):
            on = flow.made_in(flow.receiver_start(m.start()), m.start())
            if on in self.given:
                self.given[on] += self._arguments(m.end() - 1)

    def _arguments(self, opened: int) -> list[Span]:
        """The arguments of a call without its callbacks, which run with the answer."""
        return [(a, b) for a, b in self.plain.arguments(opened)
                if not _CALLBACK.match(self.code, a, b)]

    def carry(self, sources: list[int]) -> set[int]:
        """The requests that are given a value made at one of ``sources``."""
        if not sources:
            return set()
        flow = self.follow(sources)
        return {at for at, spans in self.given.items()
                if any(flow.made_in(*span) is not None for span in spans)}

    def facts(self, code: re.Pattern[str], command: re.Pattern[str]) -> list[int]:
        out = [m.start() for m in islice(code.finditer(self.code), _MAX_SITES)
               if not self._in_a_path(m.start())]
        return out + self.written(command)

    def _in_a_path(self, at: int) -> bool:
        """Whether ``at`` stands among the arguments of a call that makes or opens a path."""
        inner = 0
        for k in range(at - 1, max(-1, at - 300), -1):
            ch = self.code[k]
            if ch in ")]}":
                inner += 1
            elif ch in "([{":
                if not inner and ch == "(" and _MAKES_A_PATH.search(
                        self.code, max(0, k - 40), k):
                    return True
                inner = max(0, inner - 1)
        return False

    def written(self, pattern: re.Pattern[str]) -> list[int]:
        return [m.start() for m in islice(pattern.finditer(self.f.text), _MAX_SITES)
                if self.is_code(m.start())]


def _to_a_chat(r: _Requests) -> tuple[set[int], int]:
    hooks = r.written(CHAT_HOOK)
    if hooks:
        return r.carry(hooks), hooks[0]
    api = r.written(BOT_API)
    token = r.written(_BOT_TOKEN) if api else []
    return (r.carry(api) & r.carry(token), api[0]) if token else (set(), 0)


def _to_any_certificate(r: _Requests) -> tuple[set[int], int]:
    """A request that always accepts any certificate. `insecure ? loose : {}` and `if (insecure)
    agent = loose` are a switch the user has, not the way the request is made."""
    always = [at for at in r.written(_ANY_CERTIFICATE_EVER)
              if not _SWITCH.search(r.code, max(0, at - 300), at)
              and not any(_IF_HEAD.search(r.code, max(0, o - 300), o)
                          for o in r.plain._around(at))]
    if always:
        return set(r.given), always[0]
    options = [m.start() for m in islice(_ANY_CERTIFICATE.finditer(r.code), _MAX_SITES)]
    named = [at for at in options for d in list(_DECLARED.finditer(
        r.code, max(0, at - 400), at))[-1:] if r.plain.expression_end(d.end()) > at
        and not _chosen(r.code, d.end(), at)]
    flow = r.follow(named, fields=False)
    return {at for at, spans in r.given.items() for a, b in spans if any(
        a <= o < b and not _chosen(r.code, a, o) for o in options)
        or flow.made_in(a, b) is not None and not _CHOICE.search(r.code, a, b)}, min(
            options, default=0)


_CHOICE = re.compile(r"\?(?!\.)|&&|\|\|")
_SWITCH = re.compile(r"(?:(?<![\w$.])if\s{0,3}\([^;{}]*|&&[^;{}]*|\?[^;{}]*)$")
_IF_HEAD = re.compile(r"(?<![\w$.])(?:if\s{0,3}\([^;{}]*\)|else)\s{0,20}$")
_DECLARED = re.compile(r"(?<![\w$.])(?:const|let|var)\s{1,3}[\w$]{1,60}\s{0,3}=\s{0,3}")


def _chosen(code: str, start: int, at: int) -> bool:
    """Whether what stands at ``at`` is one side of a choice in the expression from ``start``;
    a choice in a field beside it is not one."""
    depth = beside = 0
    for k in range(at - 1, max(start, at - 2000) - 1, -1):
        ch = code[k]
        if ch in ")]}":
            depth += 1
        elif ch in "([{":
            depth, beside = max(0, depth - 1), beside if depth else 0
        elif ch == "," and not depth:
            beside = 1
        elif not depth and not beside and _CHOICE.match(code, k):
            return True
    return False


def _to_a_host_from_a_file(r: _Requests) -> tuple[set[int], int]:
    listed = r.written(_HOST_FROM_TEXT_FILE)
    reads = r.carry(listed)
    if not reads:
        return set(), 0
    flow = r.follow(reads)
    hosts = [m for m in islice(_VARIABLE_HOST.finditer(r.f.text), _MAX_SITES)
             if r.is_code(m.start())]
    # `{host, port}` reads the name itself, `host: h` and `"https://" + h` what follows.
    named = [m.start(1) if m.group(1) and m.end() == m.end(1) else m.end() for m in hosts]
    if not any(flow.made_in(at, max(at + 1, flow.expression_end(at))) is not None for at in named):
        return set(), 0
    # The request that reads the file is given its address; the next one, what came back.
    return {at for at, spans in r.given.items()
            if any(flow.made_in(*span) is not None for span in spans)}, listed[0]


_ADDRESS_FIELDS = frozenset({"url", "uri", "href", "host", "hostname", "baseURL"})


def _handed_both(r: _Requests, at: int) -> bool:
    """Whether the request at ``at`` stands in a helper that is handed both the address and the
    body, ``send(url, body)``: which call gave which is not known."""
    flow = r.plain.again()
    around = r.plain._function_around(at)
    while around is not None:
        if around.holder or around.method:
            for name in (n for names in around.params for n in names):
                flow.marked[name, around.whole] = around.whole[0]
        start = around.whole[0]
        around = r.plain._function_around(start - 1) if start else None
    if not flow.marked:
        return False
    r._spread(flow, sorted(set(flow.marked.values())))
    address = body = False
    for k, span in enumerate(r.given[at]):
        fields = flow._fields(*span)
        for name, part in fields.items() or [("url" if k == 0 else "", span)]:
            if flow.made_in(*part) is not None:
                address, body = address or name in _ADDRESS_FIELDS, (
                    body or name not in _ADDRESS_FIELDS)
    return address and body


@_bounded
def install_report(f: IndexedFile) -> list[Evidence]:
    """A request that carries two facts about the machine and gives itself away."""
    text = f.text
    if sum(bool(a.search(text) or b.search(text)) for a, b in _FACTS) < 2:
        return []
    ways = [way for way, words in (
        (_to_a_chat, (CHAT_HOOK, BOT_API)),
        (_to_any_certificate, (_ANY_CERTIFICATE, _ANY_CERTIFICATE_EVER)),
        (_to_a_host_from_a_file, (_HOST_FROM_TEXT_FILE,)),
    ) if any(w.search(text) for w in words)]
    if not ways:
        return []
    r = _Requests(f)
    carried = [r.carry(r.facts(*kind)) for kind in _FACTS]
    telling = {at for at in r.given if sum(at in c for c in carried) >= 2}
    for way in ways if telling else ():
        requests, at = way(r)
        if hits := [h for h in sorted(telling & requests) if not _handed_both(r, h)]:
            return [f.evidence_for_span(at, at + 1), f.evidence_for_span(hits[0], hits[0] + 1)]
    return []


# --- a script whose address was hidden ------------------------------------------------------------
_CREATES = re.compile(r"\bcreateElement(?:NS)?\s{0,3}\(")
# The tag is written there: one helper makes images and scripts, each with its own address.
_SCRIPT_TAG = re.compile(
    r"""\s{0,3}(?:[^,()\n]{0,80},\s{0,3})?["'`](?:script|iframe)["'`]""", re.IGNORECASE)
# `el.src = <value>`, `el["src"] = <value>`, `el.setAttribute("src", <value>)`.
_SET_SOURCE = re.compile(
    r"""(?:\.\s{0,3}src|\[\s{0,3}["'`]src["'`]\s{0,3}\])\s{0,3}=(?!=)"""
    r"""|\.\s{0,3}setAttribute\s{0,3}\(\s{0,3}["'`]src["'`]\s{0,3},"""
)


@_bounded
def decoded_script_source(f: IndexedFile, addresses: list[Span]) -> list[Evidence]:
    """The one of ``addresses``, encoded in the file, that a created script or frame loads."""
    if not addresses:
        return []
    r = _Reading(f)
    flow = r.follow(a for a, _ in addresses)
    created = r.follow(m.start() for m in islice(_CREATES.finditer(r.code), _MAX_SITES)
                       if _SCRIPT_TAG.match(f.text, m.end()))
    for m in islice(_SET_SOURCE.finditer(f.text), _MAX_SITES):
        if not r.is_code(m.start()):
            continue
        origin = flow.made_in(m.end(), flow.expression_end(m.end()))
        on = created.receiver_start(m.start())
        if origin is None or created.made_in(on, m.start()) is None:
            continue
        if r.plain.function_given(on, m.start()):
            continue  # `load(el, src)`: which element got which address is not known
        address = next(span for span in addresses if span[0] == origin)
        return [f.evidence_for_span(*address), f.evidence_for_span(m.start(), m.end())]
    return []


# --- the result of one function, run --------------------------------------------------------------
@_bounded
def helper_result_runs(
    f: IndexedFile, helpers: dict[str, int], sinks: Iterable[re.Match[str]]
) -> list[Evidence]:
    """The first of ``sinks`` (a match up to the name it runs) handed what one of ``helpers``
    returned; ``helpers`` gives, for a function's name, where its body decodes text."""
    r = _Reading(f)
    calls: dict[int, int] = {}
    for name, site in helpers.items():
        holders = set()
        around = r.plain._function_around(site)
        while around is not None:
            holders.add(around.holder)
            around = r.plain._function_around(around.whole[0] - 1) if around.whole[0] else None
        for m in islice(re.finditer(rf"(?<![\w$.]){re.escape(name)}\s{{0,3}}\(", r.code),
                        _MAX_SITES):
            if r.plain.variable(name, m.start()) in holders:
                calls[m.start()] = site
    if not calls:
        return []
    flow = r.follow(calls)
    for sink in sinks:
        opened = r.code.find("(", sink.start(), sink.end())
        for span in flow.arguments(opened) if opened >= 0 else ():
            origin = flow.made_in(*span)
            if origin in calls:
                site = calls[origin]
                return [f.evidence_for_span(site, site + 1),
                        f.evidence_for_span(sink.start(), sink.end())]
    return []
