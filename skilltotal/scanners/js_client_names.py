"""HTTP clients of a JavaScript file written under their usual names.

A rule that looks for a request by the client's usual name (``https.request(``, ``axios.post(``)
misses the same call spelled another way: ``require("https").request(``, ``const h =
require("https"); h.request(``, ``const { request: r } = require("https"); r(``, and what a
TypeScript compiler writes, ``axios_1.default.post(`` and ``(0, undici_1.request)(``.
:func:`client_name_edits` lists the replacements that write each of them the usual way.

Only a name the file itself ties to a client is replaced, and only in the block that ties it: a
bundle reuses its short names in hundreds of unrelated functions.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from itertools import islice

# Module -> the name its calls are looked for under.
_MODULES = {
    "https": "https", "http": "http", "http2": "http2", "axios": "axios", "got": "got",
    "node-fetch": "fetch", "cross-fetch": "fetch", "isomorphic-fetch": "fetch",
    "undici": "undici", "needle": "needle", "superagent": "superagent", "request": "request",
    "ky": "ky", "ofetch": "ofetch",
}
CLIENT_NAMES = frozenset(_MODULES.values())
_METHODS = r"(?:request|get|post|put|patch|fetch)"
_NAME = r"[A-Za-z_$][\w$]{0,100}"
_S = r"\s{0,20}"
_SPEC = (
    r"[\"'`](?:node:)?(?P<{0}>"
    + "|".join(re.escape(m) for m in sorted(_MODULES, key=len, reverse=True)) + r")[\"'`]"
)


def _spec(group: str) -> str:
    return _SPEC.replace("{0}", group)


# The module, as an expression: `require("https")`, the same wrapped by a compiler's import helper
# (`__importDefault(require("axios"))`), `await import("https")` with or without parentheses, or
# one of the usual names itself (`const h = https`, `const f = fetch`).
_MODULE = (
    r"(?:(?:[\w$.]{0,60}(?:[iI]mport|[iI]nterop|esm)[\w$]{0,40}\(" + _S + r")?"
    r"require" + _S + r"\(" + _S + _spec("req") + _S + r"\)(?:" + _S + r"\))?"
    r"|\(?" + _S + r"await\s{1,20}import" + _S + r"\(" + _S + _spec("imp") + _S + r"\)"
    + _S + r"\)?"
    r"|(?:(?:globalThis|global|window|self)" + _S + r"\." + _S + r")?(?P<bare>"
    + "|".join(sorted(CLIENT_NAMES, key=len, reverse=True)) + r")(?![\w$]))"
)
_DEFAULT = r"(?:" + _S + r"\??\." + _S + r"default(?![\w$]))?"
# What follows a client up to its call: the method, on the next line or after `?.` too.
_TAIL = (
    r"(?:" + _S + r"(?:\?\.|\.)" + _S + r"(?P<tail>" + _METHODS + r")(?![\w$]))?"
    r"(?:" + _S + r"\?\.(?=" + _S + r"\())?"
)
# The module used where it is written: `require("https").request(`, `require("node-fetch")(`.
_INLINE = re.compile(
    r"(?:require" + _S + r"\(" + _S + _spec("req") + _S + r"\)"
    r"|\(" + _S + r"await\s{1,20}import" + _S + r"\(" + _S + _spec("imp") + _S + r"\)" + _S
    + r"\)" + r"|(?:globalThis|global|window|self)" + _S + r"\." + _S + r"(?P<bare>fetch)"
    + r"(?![\w$]))" + _DEFAULT + _TAIL + r"(?=" + _S + r"(?:\?\.|\.|\(|\[))"
)
# `h = require("https")`, `h = https`, `r = require("https").request`: a second name.
_ASSIGNED = re.compile(
    r"(?<![\w$.])(?P<name>" + _NAME + r")" + _S + r"=" + _S + _MODULE + _DEFAULT
    + r"(?:" + _S + r"\." + _S + r"(?P<method>" + _METHODS + r"))?"
    + r"(?=[ \t]{0,20}(?:[;,)}\r\n]|$))"
)
# `import h from "https"`, `import * as h from "https"`.
_IMPORTED = re.compile(
    r"(?<![\w$.])import\s{1,20}(?:\*" + _S + r"as\s{1,20})?(?P<name>" + _NAME + r")"
    + _S + r"(?:," + _S + r"\{[^{}]{0,300}\}" + _S + r")?from" + _S + _spec("req")
)
# `import("https").then(h => ...)`, `.then(function (h) {`: a parameter that is the module.
_THEN = re.compile(
    r"(?<![\w$.])import" + _S + r"\(" + _S + _spec("req") + _S + r"\)" + _S + r"\." + _S
    + r"then" + _S + r"\(" + _S + r"(?:async\s{1,20})?(?:function" + _S + r"(?:" + _NAME + r")?"
    + _S + r")?\(?" + _S + r"(?P<name>" + _NAME + r")"
)
# `{ request: r, get } = require("https")`, `import { request as r } from "https"`.
_TAKEN_APART = re.compile(
    r"\{(?P<items>[^{}]{1,300})\}" + _S + r"=" + _S + _MODULE + _DEFAULT
    + r"(?=[ \t]{0,20}(?:[;,)}\r\n]|$))"
)
_IMPORTED_ITEMS = re.compile(
    r"(?<![\w$.])import\s{0,20}(?:" + _NAME + _S + r"," + _S + r")?\{(?P<items>[^{}]{1,300})\}"
    + _S + r"from" + _S + _spec("req")
)
_ITEM = re.compile(
    r"^\s*(?P<key>" + _NAME + r")\s*(?:(?::|\sas\s)\s*(?P<name>" + _NAME + r"))?\s*$"
)
# A member reached by a written key: `https["request"](`.
_KEYED = re.compile(
    r"(?<![\w$.])(?P<client>" + "|".join(sorted(CLIENT_NAMES, key=len, reverse=True)) + r")"
    + _S + r"(?:\?\." + _S + r")?\[" + _S + r"[\"'`](?P<method>" + _METHODS + r")[\"'`]" + _S
    + r"\](?=" + _S + r"\()"
)
# `https\n  .request(`, `https?.request(`: the usual name, written apart.
_APART = re.compile(
    r"(?<![\w$.])(?P<client>" + "|".join(sorted(CLIENT_NAMES, key=len, reverse=True)) + r")"
    + _S + r"(?:\?\.|\.)" + _S + r"(?P<tail>" + _METHODS + r")(?:" + _S + r"\?\.)?(?=" + _S + r"\()"
)
_CALLED = r"(?:" + _S + r"\?\.)?(?=" + _S + r"\()"
_USED = r"(?=" + _S + r"(?:\?\.|\.|\(|\[))"
_MAX_TIES = 100
_MAX_USES = 400

Edit = tuple[int, int, str]


def _module(m: re.Match[str]) -> str:
    groups = m.groupdict()
    spec = groups.get("req") or groups.get("imp")
    return _MODULES[spec] if spec else groups["bare"]


def _member(client: str, method: str | None) -> str:
    """The usual name of one method: `https.request`; a fetch of any client is `fetch`."""
    if not method:
        return client
    return "fetch" if method == "fetch" else f"{client}.{method}"


def client_name_edits(
    text: str, is_code: Callable[[int], bool], around: Callable[[int], tuple[int, int]]
) -> list[Edit]:
    """(start, end, new text) for each place ``text`` reaches an HTTP client by another name.

    ``is_code`` tells code from comments and strings, ``around`` gives the block that holds an
    offset. One call follows one step; apply the edits and call again for a chain
    (``const h = require("https"); const r = h.request;``).
    """
    edits: list[Edit] = []
    ties: dict[tuple[str, str, bool], list[tuple[int, int]]] = {}

    def tie(name: str, new: str, at: int, *, called: bool) -> None:
        if name != new:
            ties.setdefault((name, new, called), []).append(around(at))

    for m in islice(_INLINE.finditer(text), _MAX_TIES):
        before = text[m.start() - 1 : m.start()]
        if not (before.isalnum() or before in ("_", "$", ".")) and is_code(m.start()):
            edits.append((m.start(), m.end(), _member(_module(m), m.group("tail"))))
    for m in islice(_APART.finditer(text), _MAX_TIES):
        if is_code(m.start()):
            edits.append((m.start(), m.end(), _member(m.group("client"), m.group("tail"))))
    for m in islice(_KEYED.finditer(text), _MAX_TIES):
        if is_code(m.start()):
            edits.append((m.start(), m.end(), _member(m.group("client"), m.group("method"))))
    for m in islice(_ASSIGNED.finditer(text), _MAX_TIES):
        if is_code(m.start()):
            method = m.group("method")
            tie(m.group("name"), _member(_module(m), method), m.start(), called=bool(method))
    for pattern in (_IMPORTED, _THEN):
        for m in islice(pattern.finditer(text), _MAX_TIES):
            if is_code(m.start()):
                tie(m.group("name"), _module(m), m.start("name"), called=False)
    for pattern in (_TAKEN_APART, _IMPORTED_ITEMS):
        for m in islice(pattern.finditer(text), _MAX_TIES):
            if not is_code(m.start()):
                continue
            for part in m.group("items").split(","):
                item = _ITEM.match(part)
                if item is None:
                    continue
                key, name = item.group("key"), item.group("name") or item.group("key")
                if key == "default":
                    tie(name, _module(m), m.end(), called=False)
                elif re.fullmatch(_METHODS, key):
                    tie(name, _member(_module(m), key), m.end(), called=True)

    for (name, new, called), blocks in islice(ties.items(), _MAX_TIES):
        word = rf"(?<![\w$.]){re.escape(name)}"
        default = "" if called else _DEFAULT
        # `(0, axios_1.default)(url)`, `(0, undici_1.request)(url)`: how a compiler calls it.
        zero = re.compile(
            rf"\({_S}0{_S},{_S}{re.escape(name)}{default}"
            rf"(?:{_S}\.{_S}(?P<method>{_METHODS}))?{_S}\)(?={_S}\()")
        plain = re.compile(word + r"(?![\w$])" + default + (_CALLED if called else _TAIL + _USED))
        for start, end in dict.fromkeys(blocks):
            for m in islice(zero.finditer(text, start, end), _MAX_USES):
                if is_code(m.start()):
                    edits.append((m.start(), m.end(), _member(new, m.group("method"))))
            for m in islice(plain.finditer(text, start, end), _MAX_USES):
                if is_code(m.start()):
                    tail = None if called else m.group("tail")
                    edits.append((m.start(), m.end(), _member(new, tail)))
    return edits
