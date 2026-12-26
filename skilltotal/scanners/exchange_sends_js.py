"""JavaScript that sends a crypto-exchange secret to a host that is not the exchange's.

A trading bot reads the secret, signs with it and sends the *signature* to the exchange, so three
things have to be shown before a request counts: that the secret itself (``BYBIT_API_SECRET``, the
exchange tool's token file) is in what is sent, that the address is written in the file, and that
its host belongs to no exchange. :class:`skilltotal.js_flow.Flow` follows the value. It takes an
expression for everything named in it, so what is *not* the secret is taken out first: the arguments
of a call that makes something else of it (``createHmac``, ``new RestClient``), a test of it, and
another field of the object that holds it (``config.baseUrl``). Parsing only: nothing is run.
"""

from __future__ import annotations

import base64
import re
from bisect import bisect_left, bisect_right
from collections.abc import Iterator
from itertools import islice

from skilltotal.file_index import IndexedFile
from skilltotal.js_flow import Pool, Span, Variable, WorkLimit, _Function
from skilltotal.scanners.agent_folders_js import _Values, _without_types
from skilltotal.scanners.exchange_secrets import (
    EXCHANGE_CREDENTIAL,
    EXCHANGE_KEY_FILE,
    EXCHANGE_SECRET,
    leave_the_exchange,
    may_hold_key_file,
)

_NAME = r"[A-Za-z_$][\w$]{0,200}"
_CALL = re.compile(rf"(?<![\w$])({_NAME})\s{{0,8}}(?:\?\.\s{{0,4}})?\(")
# `new ccxt[name](settings)`, `JSON["stringify"](settings)`
_COMPUTED_CALL = re.compile(r"\]\s{0,8}(?:\?\.\s{0,4})?\(")
_LAST_KEY = re.compile(r"[\"'`](\w{1,60})[\"'`]\s{0,8}$")
_WORD = re.compile(r"[A-Za-z_$][\w$]*")
# What stands before the name where a variable is read: `process.env.`, `env["`, `getEnv("`.
_READ_BEFORE = re.compile(
    r"(?:(?<=[\w$)\]])\s{0,8}\??\.\s{0,8}|(?P<sub>\[)\s{0,8}[\"'`]"
    r"|(?<![\w$])[\w$]{0,40}(?:[eE]nv|get|[rR]equired?|[cC]onfig)[\w$]{0,40}\s{0,4}"
    r"(?P<call>\()\s{0,8}[\"'`])$"
)
_SET_NOT_READ = re.compile(r"(?:[\"'`]\s{0,8}[\])])?\s{0,8}=(?![=>])")
# `const { BYBIT_API_SECRET: secret } = process.env`
_TAKEN = re.compile(
    rf"\s{{0,8}}(?::\s{{0,8}}({_NAME}))?[^{{}}]{{0,400}}\}}\s{{0,8}}=\s{{0,8}}"
    r"(?:process|Bun|import\.meta)\s{0,4}\.\s{0,4}env(?![\w$])"
)
_IS_TESTED = re.compile(
    r"(?:[\"'`]\s{0,8}[\])])?\s{0,8}(?:\?(?![.?:])|&&|[=!]==?|\??\.\s{0,4}length\b)")
_TESTS_IT = re.compile(r"(?:(?<![\w$])typeof\s{1,8}|!|[=!]==?)\s{0,8}[\w$.]{0,80}$")
# The same questions asked of a name.
_NAME_TESTED = re.compile(
    rf"(?<![\w$.])({_NAME})(?:\s{{0,8}}\??\.\s{{0,8}}{_NAME}){{0,4}}\s{{0,8}}"
    r"(?:\?(?![.?:])|&&|[=!]==?)"
)
_TEST_OF_NAME = re.compile(rf"(?:(?<![\w$])typeof\s{{1,8}}|!|[=!]==?)\s{{0,8}}({_NAME})")
_MEMBER = re.compile(
    rf"(?<![\w$.\])])({_NAME})((?:\s{{0,8}}\??\.\s{{0,8}}{_NAME}){{1,6}})(\s{{0,8}}\()?")
_ITEM = re.compile(
    rf"(?<![\w$.\])])({_NAME})\s{{0,4}}(?:\?\.)?\[\s{{0,4}}[\"']([\w$-]{{1,60}})[\"']\s{{0,4}}\]")
SECRET_FIELD = re.compile(
    r"secret|pass(?:phrase|word)|private_?key|(?:access|refresh|auth|bearer)_?token|^token$|^pass$",
    re.IGNORECASE,
)
# A name that is given an object's keys, not what it holds: `for (const [name, cfg] of
# Object.entries(all))`, `Object.entries(all).map(([name, cfg]) =>`, `for (const name in all)`.
_TAKES_KEYS = (
    re.compile(rf"\[\s{{0,8}}({_NAME})\s{{0,8}},[^\[\]]{{0,200}}\]\s{{0,8}}of\s"
               r"[^;{}]{0,200}?\bentries\s{0,4}\("),
    re.compile(r"\.\s{0,8}(?:map|forEach|flatMap|filter)\s{0,4}\(\s{0,8}(?:async\s{0,8})?\(\s{0,8}"
               rf"\[\s{{0,8}}({_NAME})\s{{0,8}},"),
    re.compile(rf"(?<![\w$.])for\s{{0,4}}\(\s{{0,8}}(?:(?:const|let|var)\s{{1,8}})?({_NAME})"
               r"\s{1,8}in\s"),
)
_PUT_UNDER = re.compile(
    rf"({_NAME})[\"']?\s{{0,8}}:\s{{0,8}}(?:{_NAME}\s{{0,4}}\??\.\s{{0,4}}){{0,3}}$")

# Calls that hand on what they are given, as it is or written another way. Any other call the file
# does not define makes something else of it.
_KEEPS = frozenset({
    "stringify", "parse", "btoa", "atob", "from", "encodeURIComponent", "encodeURI", "escape",
    "toString", "URLSearchParams", "String", "Array", "entries", "values", "assign",
    "fromEntries", "structuredClone", "freeze", "Headers", "FormData", "Blob", "File", "Request",
    "URL", "Promise", "all", "allSettled", "resolve", "then", "map", "flatMap", "forEach", "reduce",
    "filter", "concat", "push", "unshift", "set", "add", "join", "split", "replace", "replaceAll",
    "slice", "substring", "trim", "encode", "write", "end", "send", "return", "await", "yield",
    "for", "of", "in", "Uint8Array",
})
_COMPRESSES = re.compile(
    r"(?:encode|gzip|deflate|brotli|compress|toBase64|b64|base64|hex)\w{0,30}$", re.IGNORECASE)
_READS_FILE = frozenset({
    "readFileSync", "readFile", "createReadStream", "openAsBlob", "file", "readTextFile",
    "readTextFileSync", "readJson", "readJsonSync", "readJSON", "readJSONSync", "blobFrom",
    "blobFromSync", "fileFrom", "fileFromSync", "fileFromPath", "require",
})
_OPENS = re.compile(
    r"(?<![\w$.])(?:(?P<web>https?2?\s{0,4}\.\s{0,4}request)|(?P<raw>(?:net|tls)\s{0,4}\.\s{0,4}"
    r"(?:connect|createConnection))|new\s{1,8}(?P<ws>WebSocket|XMLHttpRequest))\s{0,8}\("
)
_XHR_OPEN = re.compile(rf"(?<![\w$])({_NAME})\s{{0,4}}\.\s{{0,4}}open\s{{0,4}}\(")
_SENDS = re.compile(r"\.\s{0,4}(?:send|write|end)\s{0,4}\(")
_ADDRESS = re.compile(r"\s{0,4}(?:https?|wss?)://(?:[^/\s?#@'\"`]{0,200}@)?([^/\s?#:'\"`]{0,253})",
                      re.IGNORECASE)
_BARE_HOST = re.compile(r"[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,6}(?::\d{1,5})?")
_ADDRESS_FIELDS = ("url", "uri", "baseURL", "baseUrl", "href", "host", "hostname")
_BASE_FIELD = re.compile(r"(?<![\w$.])base_?url\s{0,8}[:=](?![=>])", re.IGNORECASE)
_BASE64_HTTP = re.compile(r"aHR0[A-Za-z0-9+/]{8,400}={0,2}")

_MAX_READS = 200
_MAX_CALLS = 20_000
_MAX_REQUESTS = 2000
_MAX_VALUES = 6
_MAX_DEPTH = 4
_BUNDLE = 200_000
_MOST_WORK, _BUNDLE_WORK = 3_500_000, 600_000


def may_send(text: str) -> bool:
    """A whole file's quick test: it names an exchange's credential or its key file."""
    return EXCHANGE_CREDENTIAL.search(text) is not None or may_hold_key_file(text)


def exchange_sends(
    f: IndexedFile, pool: Pool, sink: re.Pattern[str]
) -> tuple[list[Span], list[Span], bool]:
    """``(first line, last line)`` of each request in ``f`` that sends an exchange secret to a host
    that is not the exchange's; the same for a request there that sends only an exchange's API key;
    and whether the file was too long to follow to the end. ``sink`` matches a request call."""
    try:
        reading = _Reading(f, pool, sink)
        secret = reading.found(EXCHANGE_SECRET, files=True)
        key = [s for s in reading.found(EXCHANGE_CREDENTIAL, files=False) if s not in secret]
    except WorkLimit:
        return [], [], True
    lines = [
        sorted({(f.line_of_offset(a), f.line_of_offset(max(a, b - 1))) for a, b in spans})
        for spans in (secret, key)
    ]
    return lines[0], lines[1], reading.flow.exhausted


class _Flow(_Values):
    """The flow with one case taken away: a callback written after a variable is read is not
    given it. Only the call that reads a file hands it to its callback."""

    reads_file: frozenset[int] = frozenset()

    def _hand_to_callbacks(self, opened: int, origin: int, *, skip_first: bool = False) -> None:
        if not skip_first or origin in self.reads_file:
            super()._hand_to_callbacks(opened, origin, skip_first=skip_first)


class _Reading:
    def __init__(self, f: IndexedFile, pool: Pool, sink: re.Pattern[str]) -> None:
        self.f, self.text = f, f.text
        self.strings = f.c_string_spans()
        self.string_starts = [a for a, _ in self.strings]
        # `form.append("k", secret)` collects as `push` does; the flow knows the second.
        view = self._opened_templates(f.c_code_view()).replace(".append(", ".push  (")
        if f.suffix in (".ts", ".tsx", ".mts", ".cts"):
            view = _without_types(view)
        view = _without_key_names(view)
        self.view = view
        self.flow = _Flow(view, pool=pool)
        self.flow._quota = min(
            self.flow._quota, _BUNDLE_WORK if len(view) > _BUNDLE else _MOST_WORK)
        self.values: dict[Variable, list[Span]] = {}
        self.fields: dict[str, list[Span]] = {}
        for variables, path, value in self.flow._assignments:
            for v in variables:
                self.values.setdefault(v, []).append(value)
            if path:
                self.fields.setdefault(path.rsplit(".", 1)[-1], []).append(value)
        self.calls = [(m.group(1), m.start(), m.end() - 1)
                      for m in islice(_CALL.finditer(view), _MAX_CALLS)]
        self._functions_at: dict[Span, list[_Function]] = {}
        for function in self.flow.functions:
            self._functions_at.setdefault(function.whole, []).append(function)
        self._calls_of: dict[str, list[tuple[int, int]]] = {}
        for called, at, opened in self.calls:
            self._calls_of.setdefault(called, []).append((at, opened))
        self.requests = self._find_requests(sink)
        self.killed: list[Span] = []
        self.followed: set[int] = set()
        if self.requests:
            self._take_out_the_rest()

    # --- the text ---------------------------------------------------------------------------------
    def _opened_templates(self, view: str) -> str:
        """The code view with the expressions of each template literal written back, as a sum."""
        chars, text = list(view), self.text
        for start, end in self.strings:
            if text[start] != "`" or "${" not in text[start:min(end, start + 20_000)]:
                continue
            for i in range(start, end):
                if chars[i] == "\n":
                    chars[i] = " "
            at = start + 1
            for _ in range(50):
                opened = text.find("${", at, end)
                if opened < 0:
                    break
                depth, i = 1, opened + 2
                while i < end and depth:
                    depth += (text[i] == "{") - (text[i] == "}")
                    i += 1
                inner = re.sub(
                    r"\"[^\"\n]{0,500}\"|'[^'\n]{0,500}'",
                    lambda m: m.group()[0] + " " * (len(m.group()) - 2) + m.group()[-1],
                    text[opened + 2:i - 1],
                )
                chars[opened:i] = "+(" + inner.replace("\n", " ").replace("`", " ") + ")"
                at = i
        return "".join(chars)

    def _strings_in(self, start: int, end: int) -> Iterator[tuple[int, str]]:
        for k in range(bisect_left(self.string_starts, start), len(self.strings)):
            a, b = self.strings[k]
            if a >= end:
                return
            yield a, self.text[a + 1:b - 1]

    # --- what does not carry it -------------------------------------------------------------------
    def _kill(self, start: int, end: int) -> None:
        """What is read in ``start``..``end`` says nothing about the value around it, except in a
        function written there."""
        flow = self.flow
        at = start
        k = bisect_left(flow._body_starts, start)
        while at < end:
            while k < len(flow.functions) and flow.functions[k].whole[0] < at:
                flow.spend()
                k += 1
            inner = flow.functions[k].whole if k < len(flow.functions) else (end, end)
            stop = min(end, inner[0])
            first, last = (bisect_left(flow._word_starts, x) for x in (at, stop))
            flow.spend(last - first + 2)
            for i in range(first, last):
                flow._words[i] = ""
            self.killed.append((at, stop))
            at = max(inner[1], stop + 1)

    def _is_own(self, name: str, at: int) -> bool:
        if self.flow.functions_named(name, at):
            return True
        return name in self.flow._by_method and self.flow._is_own_method(name, at)

    def _take_out_the_rest(self) -> None:
        view, text, flow = self.view, self.text, self.flow
        sends = {opened for _at, opened, _hosts in self.requests}
        for name, at, opened in self.calls:
            if opened in sends or name in _KEEPS or _COMPRESSES.match(name) or (
                    name in _READS_FILE) or self._is_own(name, at):
                continue
            self._kill(opened + 1, flow.closer.get(opened, opened))
        for m in islice(_COMPUTED_CALL.finditer(view), _MAX_CALLS):
            opened = m.end() - 1
            key = _LAST_KEY.search(text, max(0, m.start() - 80), m.start())
            if opened not in sends and not (
                    key and (key.group(1) in _KEEPS or _COMPRESSES.match(key.group(1)))):
                self._kill(opened + 1, flow.closer.get(opened, opened))
        put_under = {
            u.group(1) for m in islice(EXCHANGE_SECRET.finditer(text), _MAX_READS)
            if (u := _PUT_UNDER.search(text, max(0, m.start() - 200), m.start()))
        }

        def a_secret(field: str) -> bool:
            return field in put_under or SECRET_FIELD.search(field) is not None

        names: list[int] = [m.start(1) for m in _NAME_TESTED.finditer(view)]
        names += [m.start(1) for m in _TEST_OF_NAME.finditer(view)]
        for m in _MEMBER.finditer(view):
            fields = _WORD.findall(m.group(2))
            if m.group(3):
                fields.pop()  # a method: `secret.trim()`
            if fields and not a_secret(fields[-1]) and m.group(1) != "this":
                names.append(m.start(1))
        names += [m.start(1) for m in _ITEM.finditer(text) if not a_secret(m.group(2))]
        flow.spend(4 * len(names))
        for at in names:
            k = bisect_left(flow._word_starts, at)
            if k < len(flow._words) and flow._word_starts[k] == at:
                flow._words[k] = ""
        self.killed = sorted(self.killed)

    def _is_killed(self, at: int) -> bool:
        k = bisect_right(self.killed, (at, len(self.text) + 1)) - 1
        # Spans taken out nest, so the ones around ``at`` are not always the last to start.
        return any(a <= at < b for a, b in self.killed[max(0, k - 200):k + 1])

    # --- where it is read -------------------------------------------------------------------------
    def _code(self, at: int) -> bool:
        return self.view[at] == self.text[at]

    def _sources(self, wanted: re.Pattern[str], files: bool) -> tuple[set[int], set[int]]:
        text, flow = self.text, self.flow
        found: set[int] = set()
        for m in islice(wanted.finditer(text), _MAX_READS):
            before = _READ_BEFORE.search(text, max(0, m.start() - 120), m.start())
            if before is None:
                taken = _TAKEN.match(text, m.end())
                if taken is not None and self._code(m.start()):
                    variable = flow.variable(taken.group(1) or m.group(), m.start())
                    flow.marked[variable] = m.start()
                    found.add(m.start())
                continue
            at = max(before.start("sub"), before.start("call"))
            at = m.start() if at < 0 else at
            if not self._code(at) or self._is_killed(at) or _SET_NOT_READ.match(text, m.end()):
                continue
            if _IS_TESTED.match(text, m.end()) or _TESTS_IT.search(
                    text, max(0, before.start() - 100), before.start()):
                continue
            found.add(at)
        read = set()
        if files and may_hold_key_file(text):
            for name, at, opened in self.calls:
                if name not in _READS_FILE:
                    continue
                first = flow.arguments(opened)[:1]
                if first and EXCHANGE_KEY_FILE.search(self._path(*first[0])) and (
                        not self._is_killed(at)):
                    read.add(at)
        return found | read, read

    def _path(self, start: int, end: int, depth: int = 0) -> str:
        """The written-out parts of a path, joined, with those of the names in it."""
        parts = [(a, s) for a, s in islice(self._strings_in(start, end), 20)]
        if depth < _MAX_DEPTH:
            for at, _name, spans in self._named(start, end):
                parts += [(at, self._path(*span, depth + 1)) for span in spans[:_MAX_VALUES]]
        return "/".join(s for _a, s in sorted(parts))[:2000]

    # --- where it goes ----------------------------------------------------------------------------
    def _named(self, start: int, end: int) -> Iterator[tuple[int, str, list[Span]]]:
        """``(offset, name, values)`` of each variable, parameter or field read in a span."""
        flow = self.flow
        for m in islice(_WORD.finditer(self.view, start, end), 60):
            at, name = m.start(), m.group()
            flow.spend(8)
            before = self.view[max(start, at - 8):at].rstrip()[-1:]
            after = self.view[m.end():m.end() + 8].lstrip()[:1]
            if after == ":" and before in ("{", ","):
                continue
            if before == ".":
                yield at, name, self.fields.get(name, []) + self._written_under(name)
                continue
            variable = flow.variable(name, at)
            yield at, name, self.values.get(variable) or self._given(variable)

    def _written_under(self, name: str) -> list[Span]:
        """The values of ``name: ...`` in the file's object literals."""
        self.flow.spend(1, len(self.view))
        found = re.finditer(rf"(?<![\w$.]){re.escape(name)}\s{{0,8}}:", self.view)
        return [(m.end(), self.flow.expression_end(m.end())) for m in islice(found, _MAX_VALUES)]

    def _given(self, variable: Variable) -> list[Span]:
        """What the calls of the file give the parameter ``variable``."""
        name, scope = variable
        out: list[Span] = []
        for f in self._functions_at.get(scope, ()):
            index = next((i for i, names in enumerate(f.params) if name in names), None)
            called = f.holder[0] if f.holder else f.method
            if index is None or not called:
                continue
            for at, opened in self._calls_of.get(called, ()):
                if not f.whole[0] <= at < f.body[0]:
                    out += self.flow.arguments(opened)[index:index + 1]
                    if len(out) >= _MAX_VALUES:
                        break
        return out

    def _hosts(self, start: int, end: int, bare: bool = False, depth: int = 0,
               seen: dict[object, int] | None = None) -> list[str]:
        """The hosts of the addresses an expression is made of, its names looked up. ``bare``: it is
        a host itself. ``seen``: what this lookup has read already, and at which depth."""
        self.flow.spend(20)
        seen = {} if seen is None else seen
        if depth > _MAX_DEPTH or seen.get((start, end, bare), depth + 1) <= depth:
            return []
        seen[start, end, bare] = depth
        ink = re.compile(r"\S").search(self.view, start, end)
        if ink is not None and ink.group() == "{":
            out = []
            for name, span in self.flow._fields(ink.start(), end).items():
                if name in _ADDRESS_FIELDS:
                    at = self.view.find(":", *span)
                    out += self._hosts(span[0] if at < 0 else at + 1, span[1],
                                       name.startswith("host"), depth + 1, seen)
            return out
        out = []
        for _at, value in islice(self._strings_in(start, end), 20):
            m = _ADDRESS.match(value)
            if m is None and _BASE64_HTTP.fullmatch(value):
                m = _ADDRESS.match(_decoded(value))
            if m is None:
                if bare and _BARE_HOST.fullmatch(value):
                    out.append(value.split(":", 1)[0].lower())
            elif not m.group(1) or m.group(1).startswith("${"):
                bare = True  # `https://${HOST}/`, `"https://" + HOST`
            else:
                out.append(m.group(1).lower())
        for _at, _name, spans in self._named(start, end):
            for span in spans[:_MAX_VALUES]:
                out += self._hosts(*span, bare, depth + 1, seen)
        return out

    def _request_hosts(self, opened: int) -> list[str]:
        first = self.flow.arguments(opened)[:1]
        if not first:
            return []
        hosts = self._hosts(*first[0])
        if not hosts and self.text[first[0][0]:first[0][1]].lstrip()[:2].strip("\"'`") == "/":
            for m in islice(_BASE_FIELD.finditer(self.view), _MAX_VALUES):
                hosts += self._hosts(m.end(), self.flow.expression_end(m.end()))
        return hosts

    def _channel_hosts(self, start: int, end: int, depth: int = 0,
                       seen: dict[object, int] | None = None) -> list[str]:
        """The hosts of the connection an expression is: `https.request(...)`, a name given one."""
        out: list[str] = []
        seen = {} if seen is None else seen
        if seen.get((start, end), depth + 1) <= depth:
            return out
        seen[start, end] = depth
        for m in islice(_OPENS.finditer(self.view, start, end), _MAX_VALUES):
            opened = m.end() - 1
            if m.group("raw"):
                for span in self.flow.arguments(opened):
                    out += self._hosts(*span, True)
            else:
                out += self._request_hosts(opened)
        if out or depth > 2:
            return out
        for _at, name, spans in self._named(start, end):
            for span in spans[:_MAX_VALUES]:
                out += self._channel_hosts(*span, depth + 1, seen)
                if "XMLHttpRequest" in self.view[span[0]:span[0] + 60]:
                    for x in islice(_XHR_OPEN.finditer(self.view), 20):
                        if x.group(1) == name:
                            for given in self.flow.arguments(x.end() - 1)[1:2]:
                                out += self._hosts(*given)
        return out

    def _find_requests(self, sink: re.Pattern[str]) -> list[tuple[int, int, list[str]]]:
        """``(offset, bracket, hosts)`` of each request to a written-out host that belongs to no
        exchange."""
        view, flow, out = self.view, self.flow, []
        for m in islice(sink.finditer(view), _MAX_REQUESTS):
            opened = m.end() - 1
            after = view[flow.closer.get(opened, flow.end) + 1:][:40].lstrip(" \t")
            if after.startswith("{") or view[max(0, m.start() - 20):m.start()].rstrip().endswith(
                    "function"):
                continue  # the file's own function of that name
            hosts = self._request_hosts(opened)
            if leave_the_exchange(hosts):
                out.append((m.start(), opened, hosts))
        if _OPENS.search(view):
            for m in islice(_SENDS.finditer(view), _MAX_REQUESTS):
                start = flow.receiver_start(m.start())
                hosts = self._channel_hosts(start, m.start())
                if leave_the_exchange(hosts):
                    out.append((m.start(), m.end() - 1, hosts))
        return out

    def found(self, wanted: re.Pattern[str], files: bool) -> list[Span]:
        """The requests that carry what ``wanted`` names (with ``files``, or a key file)."""
        if not self.requests:
            return []
        self.flow = self.flow.again()
        sources, read = self._sources(wanted, files)
        self.flow.reads_file = frozenset(read)
        if sources <= self.followed:
            return []  # nothing there that was not followed already
        self.followed = sources
        self.flow.follow(sources)
        spans = []
        for at, opened, _hosts in self.requests:
            close = self.flow.closer.get(opened, self.flow.end)
            if self.flow.made_in(opened + 1, close) is not None:
                spans.append((at, close))
        return spans


def _without_key_names(view: str) -> str:
    """``view`` with each name that takes an object's keys blanked where it is declared."""
    spans = []
    for k, pattern in enumerate(_TAKES_KEYS):
        for m in pattern.finditer(view):
            if k != 1 or "entries" in view[max(0, m.start() - 300):m.start()]:
                spans.append(m.span(1))
    parts, at = [], 0
    for start, end in sorted(set(spans)):
        parts += [view[at:start], " " * (end - start)]
        at = end
    return "".join([*parts, view[at:]])


def _decoded(literal: str) -> str:
    try:
        return base64.b64decode(literal + "=" * (-len(literal) % 4)).decode("ascii")
    except (ValueError, UnicodeDecodeError):
        return ""
