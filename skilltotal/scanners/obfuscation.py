"""Obfuscation indicator detection.

A decode-and-execute chain (e.g. ``eval(atob(...))``) is a confirmed, evidence-backed
finding. Weaker indicators that cannot be confirmed as malicious on their own — a lone
large base64 blob, heavy hex escaping, or an extremely long (minified) line — are routed
to ``needs_review`` rather than inflating the score.
"""

from __future__ import annotations

import bisect
import re
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from itertools import chain, islice
from typing import NamedTuple

from skilltotal.concat_normalize import assigned_once
from skilltotal.file_index import (
    FileIndex,
    IndexedFile,
    _c_code_spans,
    _js_opens_statement_header,
    _js_regex_end,
    _offset_in_spans,
)
from skilltotal.models import Capability, Evidence, Finding, NeedsReview, Severity, ThreatClass
from skilltotal.name_patterns import any_of as _names
from skilltotal.regex_lead import quick
from skilltotal.scanners.base import (
    MAX_EVIDENCE_SCANNED,
    RuleSpec,
    Scanner,
    ScanResult,
    _finding_from_rule,
    aggregated_review,
    alternation,
    findings_from_rules,
)
from skilltotal.scanners.python_literal_fold import SINK_EXEC, python_decoded_sinks
from skilltotal.text_normalize import original_span

CATEGORY = "obfuscation"

# The optional ``\w+\.`` prefix tolerates a module alias (``import base64 as b`` ->
# ``b.b64decode``); a method literally named ``b64decode`` is essentially always base64.
# A hex decoder by its usual names (`hexDecode`, `fromHex`, `hex2str`, `unhex`, ...).
_HEX_DECODER = (
    r"(?:[\w$]+\.)?(?i:hex_?decode|decode_?hex|from_?hex|unhex|"
    r"hex_?(?:2|to_?)(?:str|string|ascii|utf8|text))\s*\("
)
# What a sink may run straight from a decoder: Python's decoders, and the JavaScript ones --
# `atob`, Buffer-decoded base64 or hex (`new Function(Buffer.from(h, "hex").toString())()`), a hex
# decoder, and a string literal written entirely as escapes, which the parser decodes.
# Text assembled from character codes: `"".join(chr(c) for c in (105, ...))`,
# `"".join(map(chr, codes))`, `bytes([105, ...]).decode()`. No decoder name appears, yet run through
# exec it is the same hidden payload.
_PY_CODEPOINTS = (
    r"(?:[\"']{2}\.join\(\s*(?:map\(\s*chr\s*,|\[?\s*chr\s*\()"
    r"|(?:bytes|bytearray)\(\s*[\[(]\s*\d{1,3}\s*,)"
)
_PY_DECODE_CALL = (
    r"(?:\w+\.)?b64decode|bytes\.fromhex|codecs\.decode|(?:binascii\.)?(?:unhexlify|a2b_hex)\s*\("
    r"|" + _PY_CODEPOINTS
    # A compressed blob is as opaque as an encoded one: `exec(zlib.decompress(blob))`.
    + r"|(?:zlib|gzip|bz2|lzma)\.decompress\s*\("
)
# A char-code array (`String.fromCharCode(...codes)`, `.apply(null, codes)`) and the
# percent-escape pair (`unescape(...)`, `decodeURIComponent(escape(...))`) decode text as surely
# as atob does. They count only right inside a code sink, like every decoder here: a polyfill
# that builds a string from char codes runs nothing.
_JS_CHAR_DECODER = (
    r"String\.fromCharCode\s*(?:\.\s*(?:apply|call)\s*)?\(|unescape\s*\("
    r"|decodeURIComponent\s*\(\s*escape\s*\("
    # The same array one code at a time: `codes.map((n) => String.fromCharCode(n)).join("")`.
    r"|(?:[\w$]{1,60}|\[[\dxXa-fA-F,\s]+\])\s{0,3}\.\s{0,3}map\s{0,3}\(\s{0,3}(?:\(?\s{0,3}[\w$]{1,40}\s{0,3}\)?\s{0,3}=>\s{0,3})?"
    r"String\s{0,3}\.\s{0,3}fromCharCode\b"
    # Bytes turned back into text: `new TextDecoder().decode(bytes)`.
    r"|new\s{1,5}TextDecoder\s{0,3}\([^()\n]{0,40}\)\s{0,3}\.\s{0,3}decode\s{0,3}\("
)
_JS_DECODE_CALL = (
    r"atob\s*\(|Buffer\.from\s*\([^)]*['\"](?i:base64(?:url)?|hex)['\"]|" + _HEX_DECODER
    + r"|['\"`](?:\\x[0-9A-Fa-f]{2}|\\u00[0-9A-Fa-f]{2}|\\u\{[0-9A-Fa-f]{1,6}\}){8}|" + _JS_CHAR_DECODER  # noqa: E501
)
# A template literal with the decode in one of its values runs it as surely as the bare call does:
# `setTimeout(`${atob(blob)}`, 0)`, tagged or not (`eval(String.raw`${atob(blob)}`)`), after
# text or other values (`` ` ${atob(blob)}` ``, `` `${""}${atob(blob)}` ``).
_JS_TEMPLATE_WRAP = r"(?:(?:String\s*\.\s*raw\s*)?`(?:[^`\\]|\\.){0,300}?\$\{\s*)?"
# Code sinks reached without an `eval(` / `Function(` token (each starts with a literal): a vm
# script or context run, eval looked up on the global object, and the Function constructor reached
# through a constructor chain (`(function(){}).constructor`, `[].constructor.constructor`).
_JS_INDIRECT_SINKS = (
    r"vm\s*\.\s*(?:Script|runInThisContext|runInNewContext|runInContext|compileFunction)",
    r"runIn(?:This|New)Context",
    r"globalThis\s*(?:\.\s*eval|\[\s*['\"`]eval['\"`]\s*\])",
    r"global\s*(?:\.\s*eval|\[\s*['\"`]eval['\"`]\s*\])",
    r"window\s*(?:\.\s*eval|\[\s*['\"`]eval['\"`]\s*\])",
    r"\(\s*(?:(?:async\s*)?function\s*\*?\s*\(\s*\)\s*\{\s*\}|\(\s*\)\s*=>\s*\{\s*\}"
    r"|\{\s*\}\s*\)\s*\.\s*constructor)\s*\)?\s*\.\s*constructor",
    r"\[\s*\]\s*\.\s*constructor\s*\.\s*constructor",
    # `Object.getPrototypeOf(async function () {}).constructor`: the constructor of async code.
    r"getPrototypeOf\s*\(\s*(?:async\s*)?(?:function\s*\*?\s*(?:[\w$]{1,40}\s*)?\(\s*\)\s*\{\s*\}"
    r"|\(\s*\)\s*=>\s*\{\s*\})\s*\)\s*\.\s*constructor",
    *(rf"{q}{q}\s*\.\s*constructor\s*\.\s*constructor" for q in ("'", '"', "`")),
)
# One alternative per sink, each starting with a literal character. That is what lets the regex
# engine skip ahead to the few places a match can begin; an alternative opening with a group such
# as `(?:eval|Function)` or with `\b` turns that off for the whole regex (it ran five to ten times
# slower over a large package), and a dozen alternatives sharing `eval(` re-test it at every `e`.
_DECODE_EXEC_ALTERNATIVES = (
    # `exec(compile(zlib.decompress(b64decode(blob)), "<x>", "exec"))`: compiled first, the same.
    rf"exec\s*\(\s*(?:compile\s*\(\s*)?(?:{_PY_DECODE_CALL})",
    # `eval?.(atob(blob))`: the optional-call operator between the name and the paren.
    rf"eval\s*(?:\?\s*\.\s*)?\(\s*(?:compile\s*\(\s*)?(?:{_PY_DECODE_CALL}"
    rf"|{_JS_TEMPLATE_WRAP}(?:{_JS_DECODE_CALL}))",
    # Indirect eval to dodge a literal ``eval(`` token: ``(0, eval)(atob(...))``.
    r"\(\s*[\w$.]{1,30}\s*,\s*eval\s*\)\s*\(\s*(?:atob|Buffer\.from)\s*\(",
    rf"Function\s*(?:\?\s*\.\s*)?\(\s*{_JS_TEMPLATE_WRAP}(?:{_JS_DECODE_CALL})",
    # A string handed to a timer is evaluated like eval's: `setTimeout(atob(blob), 0)`.
    rf"set(?:Timeout|Interval)\s*\(\s*{_JS_TEMPLATE_WRAP}(?:{_JS_DECODE_CALL})",
    # eval or the Function constructor reached through Reflect, so no `eval(` token appears:
    # `Reflect.apply(eval, null, [atob(blob)])`, `Reflect.construct(Function, [atob(blob)])`.
    rf"Reflect\s*\.\s*apply\s*\(\s*(?:eval|Function|setTimeout|setInterval)\s*,[^,()\n]{{0,40}},\s*\[?\s*(?:{_JS_DECODE_CALL})",
    rf"Reflect\s*\.\s*construct\s*\(\s*Function\s*,\s*\[?\s*(?:{_JS_DECODE_CALL})",
    *(rf"{sink}\s*\(\s*(?:{_JS_DECODE_CALL})" for sink in _JS_INDIRECT_SINKS),
)
_DECODE_EXEC = alternation(*_DECODE_EXEC_ALTERNATIVES)
# The decoder's argument left out with an ellipsis: `eval(atob(...))` in a markdown list of
# techniques names one. Neither language can run it (`atob(...)` is a syntax error in JavaScript,
# `b64decode(...)` is handed Ellipsis in Python); a spread (`atob(...parts)`) is not this.
_ELLIPSIS_ARGUMENT = re.compile(r"[ \t]*(?:\.\.\.|…)[ \t]*\)")
_NAMING_SUFFIXES = (".md", ".mdx", ".markdown")


def _drop_named_only(index: FileIndex, findings: list[Finding]) -> list[Finding]:
    """``findings`` without the ST-OBF-DECODE-EXEC evidence lines of a markdown file where every
    decode-and-execute has an ellipsis for its argument. Nothing is dropped when the evidence
    reached its cap: named-only lines could have crowded a real match out of it."""
    direct = next((f for f in findings if f.id == "ST-OBF-DECODE-EXEC"), None)
    if direct is None or len(direct.evidence) >= MAX_EVIDENCE_SCANNED or not any(
        e.file.lower().endswith(_NAMING_SUFFIXES) for e in direct.evidence
    ):
        return findings
    # Per markdown file, the lines that hold a decode-and-execute with a real argument and the
    # lines that hold one with an ellipsis.
    real: dict[str, set[int]] = {}
    named: dict[str, set[int]] = {}
    for f in index.select(suffixes=_NAMING_SUFFIXES):
        for m in _DECODE_EXEC.finditer(f.text):
            line = f.line_of_offset(m.start())
            target = named if _ELLIPSIS_ARGUMENT.match(f.text, m.end()) else real
            target.setdefault(f.relpath, set()).add(line)

    def named_only(ev: Evidence) -> bool:
        lines = set(range(ev.line_start, ev.line_end + 1))
        return bool(lines & named.get(ev.file, set())) and not lines & real.get(ev.file, set())

    kept = [e for e in direct.evidence if not named_only(e)]
    if len(kept) == len(direct.evidence):
        return findings
    others = [f for f in findings if f is not direct]
    if not kept:
        return others
    return [replace(direct, evidence=kept), *others]


# Anchored at the start of a word: unanchored, the optional `name.` prefix of a hex decoder
# re-scanned every word of a long identifier or hex string from each of its characters.
_JS_DECODE_CALL_RE = re.compile(r"(?<![\w$])(?:" + _JS_DECODE_CALL + ")")

# The same decode and execute split over two statements: the decoded text is kept in a variable
# that eval / the Function constructor / exec then runs (`const stage = Buffer.from(h, "hex")
# .toString(); new Function(stage)()`, or `stage` assigned a literal written entirely as escapes).
# Both halves must be there, and the sink must take that very variable: a hex utility, or a
# `new Function("return this")`, is not a decode-and-execute.
_JS_DECODED_VARIABLE = re.compile(
    # Starts with the keyword itself, so the engine can skip to the letters it begins with; the
    # word boundary in front is checked in code. An optional TypeScript annotation:
    # `const stage: string = ...`.
    r"(?:const|let|var)\s+([A-Za-z_$][\w$]{0,60})(?:\s*:\s*[\w$.<>\[\]| ]{1,40}?)?\s*=\s*(?:"
    r"Buffer\.from\s*\([^;\n]{0,200}?['\"](?i:hex|base64(?:url)?)['\"]"
    r"|(?:window\.|globalThis\.)?atob\s*\("
    r"|(?:globalThis|global|window|self)\s*\[\s*(?:'atob'|\"atob\"|`atob`)\s*\]\s*\("
    r"|" + _HEX_DECODER
    + r"|['\"`](?:\\x[0-9A-Fa-f]{2}|\\u00[0-9A-Fa-f]{2}|\\u\{[0-9A-Fa-f]{1,6}\}){8}"
    r"|" + _JS_CHAR_DECODER
    + r")"
)
# A code sink and the variable it runs (for the Function constructor, its last argument, the body).
# Like the regexes above, it starts with a literal; the word boundary in front is checked in code.
_JS_SINK_HEADS = (
    r"eval|Function|vm\.runIn(?:This|New)Context|vm\.Script|"
    + "|".join(_JS_INDIRECT_SINKS[2:])
)
# A timer evaluates only its FIRST argument as code (`setTimeout(stage, 0)`); the delay and the
# callback's own arguments are never run. Reading any later argument as the code paired a bundle's
# hex-decoded `r` with an unrelated class method `setTimeout(e, t, r) {...}` declared nearby.
_JS_TIMER_HEADS = r"setTimeout|setInterval"


def _js_code_sink(heads: str, timers: str = _JS_TIMER_HEADS) -> re.Pattern[str]:
    """``heads`` (sinks whose code may be the last argument) or ``timers`` (sinks that run their
    first argument), then the variable run."""
    return re.compile(
        rf"(?:(?:{heads})\s*\(\s*(?:[^()\n]{{0,200}},\s*)?|(?:{timers})\s*\(\s*)"
        r"([A-Za-z_$][\w$]{0,60})(?:\.toString\(\s*\))?\s*[,)]"
    )


_JS_CODE_SINK = _js_code_sink(_JS_SINK_HEADS)
_PY_DECODED_VARIABLE = re.compile(
    r"(?m)^[ \t]*([A-Za-z_]\w{0,60})\s*=\s*(?:"
    r"bytes\.fromhex\s*\(|(?:binascii\.)?(?:unhexlify|a2b_hex)\s*\("
    r"|codecs\.decode\s*\([^)\n]{0,200}['\"]hex['\"]|(?:\w+\.)?b64decode\s*\("
    r"|[bru]{0,2}['\"](?:\\x[0-9A-Fa-f]{2}|\\u[0-9A-Fa-f]{4}|\\N\{[^}\n]{1,40}\}){8}"
    r"|" + _PY_CODEPOINTS
    # Decompressed or deserialized into a name, then run: `code = marshal.loads(blob); exec(code)`
    # is `exec(marshal.loads(blob))` split over two statements.
    + r"|(?:zlib|gzip|bz2|lzma)\.decompress\s*\("
    r"|(?:c?[Pp]ickle|_pickle|dill|marshal|jsonpickle)\.(?:loads?|decode)\s*\("
    r")"
)
# Builtins only: `re.compile(pattern)` is not a sink, so a `.` in front rules a match out (in code).
_PY_CODE_SINK = re.compile(r"(?:exec|eval|compile)\s*\(\s*([A-Za-z_]\w{0,60})\b")
_FLOW_REACH = 4000
# The characters one file's promise and array callbacks may walk back to find what each is
# called on (``_chain_walk``): as much as 200 chains of the longest reach. The first
# ``_FREE_CHAIN_WALK`` characters of each walk are free, so short ones (`q.then(...)`,
# `[].forEach(eval)`) never use it up, however many there are.
_CHAIN_WALK_BUDGET = 200 * _FLOW_REACH
_FREE_CHAIN_WALK = 64
# How far back of where a receiver was read up to a decode call may start and still run past it.
_MAX_DECODE_CALL = 64
# Every sink above contains one of the first tokens, every decoded source one of the second.
_JS_SINK_TOKENS = (
    "eval", "Function", "setTimeout", "setInterval", "runIn", "Script", "constructor",
)
_PY_SINK_TOKENS = ("exec", "eval", "compile")
_JS_SOURCE_TOKENS = (
    "Buffer.from", "atob", "hex", "Hex", "HEX", "\\x", "\\u00", "\\u{", "fromCharCode", "escape",
    "TextDecoder",
)
_PY_SOURCE_TOKENS = (
    "fromhex", "unhexlify", "a2b_hex", "codecs", "b64decode", "\\x", "\\u", "\\N", "chr", "bytes(",
    "bytearray(",
    "decompress", "loads", "jsonpickle",
)
# Names bound once to a code sink, so that a call through the name is that sink: `_run = exec`,
# `const run = globalThis["eval"]`, `const F = (function(){}).constructor`. JavaScript bindings
# are read on the concat-folded text, where `globalThis["ev" + "al"]` reads `globalThis["eval"]`.
_PY_SINK_BINDING = re.compile(
    r"(?m)^[ \t]*([A-Za-z_]\w{0,60})[ \t]*=[ \t]*(?:builtins\.)?(?:exec|eval|compile)"
    r"[ \t]*(?:#.*)?$"
)
_JS_SINK_HANDLE = "|".join((
    r"eval", r"Function", r"\(\s*[\w$.]{1,30}\s*,\s*eval\s*\)",
    r"vm\s*\.\s*(?:runInThisContext|runInNewContext|runInContext|compileFunction)",
    *_JS_INDIRECT_SINKS[2:],
))
_JS_SINK_BINDING = re.compile(
    r"(?:const|let|var)\s+([A-Za-z_$][\w$]{0,60})\s*=\s*(?:(?:Object|Reflect)\s*\.\s*(?=getPro))?"
    r"(?:" + _JS_SINK_HANDLE + r")\s*(?=[;\n\r])"
)
_JS_SUFFIXES = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")
_PY_SUFFIXES = (".py", ".pyw")


_ARGUMENTS_CLOSE = re.compile(r"[^()\n]{0,200}\)")
_BODY_OPENS = re.compile(r"[ \t]*\{")


def _defines_a_method(text: str, run: re.Match[str]) -> bool:
    """True when the "call" is a method definition: `setTimeout(e,t,r){...}` in a class or object
    body, its parameter list followed by a body on the same line. A call cannot be written that
    way (a block after a call needs a line break or a `;`), so nothing that runs is set aside.
    A bundled clock class with such a method, in a file that also hex-decodes into a one-letter
    name, read as the decoded text run by a timer (reputable-package sweep, 2026-12-05)."""
    end = run.end()
    if text[end - 1] != ")":
        close = _ARGUMENTS_CLOSE.match(text, end)
        if close is None:
            return False
        end = close.end()
    return _BODY_OPENS.match(text, end) is not None


def _calls_to(text: str, name: str) -> Iterator[re.Match[str]]:
    """The calls `name(` in ``text`` where ``name`` is a whole name, not a member (`a.name(`).
    The name leads the regex, so the engine can skip to where it occurs."""
    for call in re.finditer(rf"{re.escape(name)}\s*\(", text):
        if _starts_a_word(text, call.start(), "_$."):
            yield call


def _starts_a_word(text: str, start: int, word_chars: str) -> bool:
    """True if nothing that continues an identifier (letters, digits, ``word_chars``) sits right
    before ``start``: `eval(` but not `myeval(`, `Function(` but not `isFunction(`."""
    if not start:
        return True
    before = text[start - 1]
    return not (before.isalnum() or before in word_chars)


# A decoded value copied or lightly reshaped into a second name (`const stage = raw.replace(
# /\s+$/, "")`): the sink then runs the second name, so the decode and the run share no name.
_JS_COPY_CHAIN = (
    r"\s*(?:\.\s*(?:replace|replaceAll|trim|trimEnd|trimStart|slice|substring|toString|split|reverse|join|concat|map)"
    r"\s*\([^;\n]{0,200}\)\s*){0,4}"
)
_JS_COPY_TAIL = _JS_COPY_CHAIN + r"(?=[;\n\r])"


def _decoded_copies(text: str, decoded: list[re.Match[str]]) -> list[re.Match[str]]:
    """The one-hop copies of the decoded names: `const b = a.replace(...)` for a decoded `a`."""
    names = sorted({m.group(1) for m in decoded})[:_MAX_FLOW_NAMES]
    if not names:
        return []
    copy = re.compile(
        r"(?:const|let|var)\s+([A-Za-z_$][\w$]{0,60})\s*=\s*(?:" + _names(names) + r")(?![\w$])"
        + _JS_COPY_TAIL
    )
    copies = [m for m in copy.finditer(text) if _starts_a_word(text, m.start(), "_$")]
    if not copies:
        return []  # most files copy no decoded value: skip the pass over every assignment
    once = assigned_once(text, ".js")
    return [m for m in copies if m.group(1) in once]


_PY_COPY_METHODS = r"(?:decode|strip|lstrip|rstrip|replace|splitlines|split|encode|translate)"


def _py_decoded_copies(text: str, decoded: list[re.Match[str]]) -> list[re.Match[str]]:
    """The one-hop copies of the decoded names in Python: `code = "\\n".join(l for l in
    raw.splitlines() if l.strip())` for a decoded `raw`, so the sink runs a name the decode never
    bound. Only a string method called on the decoded name counts as reshaping it."""
    names = sorted({m.group(1) for m in decoded})[:_MAX_FLOW_NAMES]
    if not names:
        return []
    copy = re.compile(
        r"(?m)^[ \t]*([A-Za-z_]\w{0,60})[ \t]*=[ \t]*[^\n]{0,200}?(?<![\w.])"
        + "(?:" + _names(names) + r")\s{0,3}\.\s{0,3}" + _PY_COPY_METHODS + r"\s{0,3}\("
    )
    copies = list(copy.finditer(text))
    if not copies:
        return []
    once = assigned_once(text, ".py")
    return [m for m in copies if m.group(1) in once]


def _decoded_then_executed(index: FileIndex) -> list[Evidence]:
    """Evidence for a decoded value kept in a variable and run a few statements later: the
    assignment that decodes it, then the call that executes it. Each file's sinks are indexed by
    the variable they run once, so the cost stays linear in the file."""
    evidence: list[Evidence] = []
    for f in index.select(suffixes=_JS_SUFFIXES + _PY_SUFFIXES):
        # JavaScript is read with spliced literals joined (`globalThis["ev" + "al"]`).
        text, idx = _view(f)
        if f.suffix in _PY_SUFFIXES:
            source, sink = _PY_DECODED_VARIABLE, _PY_CODE_SINK
            sinks, sources, before_sink = _PY_SINK_TOKENS, _PY_SOURCE_TOKENS, "_."
        else:
            source, sink = _JS_DECODED_VARIABLE, _JS_CODE_SINK
            sinks, sources, before_sink = _JS_SINK_TOKENS, _JS_SOURCE_TOKENS, "_$"
        # No sink or no decoder in the file: substring checks skip it before any regex runs.
        if not (any(t in text for t in sinks) and any(t in text for t in sources)):
            continue
        decoded = [m for m in source.finditer(text) if _starts_a_word(text, m.start(), "_$")]
        encodings = _encoding_names(f, text) if f.suffix in _JS_SUFFIXES else []
        if encodings:
            by_name = re.compile(
                r"(?:const|let|var)\s+([A-Za-z_$][\w$]{0,60})\s*=\s*Buffer\.from\s*\("
                rf"[^;\n]{{0,200}}?,\s*(?:{_names(encodings)})\s*\)"
            )
            decoded += [m for m in by_name.finditer(text) if _starts_a_word(text, m.start(), "_$")]
            decoded.sort(key=lambda m: m.start())
        # A name given a call of an atob alias (`const d = atob; var s = d(blob)`): every such
        # call, however many the file makes in front of it.
        atob_aliases = (
            _alias_calls(f, f.text)[0] if f.suffix in _JS_SUFFIXES and "atob" in text else []
        )
        if atob_aliases:
            by_alias = re.compile(
                r"(?:const|let|var)\s+([A-Za-z_$][\w$]{0,60})(?:\s*:\s*[\w$.<>\[\]| ]{1,40}?)?"
                rf"\s*=\s*(?:{_names(atob_aliases)})\s*\("
            )
            decoded += [
                m for m in by_alias.finditer(text) if _starts_a_word(text, m.start(), "_$")
            ]
            decoded.sort(key=lambda m: m.start())
        if not decoded:
            continue
        if f.suffix in _JS_SUFFIXES:
            decoded += _decoded_copies(text, decoded)
        else:
            decoded += _py_decoded_copies(text, decoded)
        aliases = _sink_aliases(f, text)
        script = f.suffix in _JS_SUFFIXES
        names = _sink_names(f) if script else None
        named = names.heads() if names is not None else []
        plain = sink
        if aliases and f.suffix in _PY_SUFFIXES:
            sink = re.compile(
                rf"(?:exec|eval|compile|{_names(aliases)})\s*\(\s*([A-Za-z_]\w{{0,60}})\b"
            )
        elif aliases or named:
            heads = "|".join([*_one_head(aliases), _JS_SINK_HEADS])
            plain = _js_code_sink(heads)
            sink = _js_code_sink(heads, "|".join([_JS_TIMER_HEADS, *named]))
        runs: dict[str, list[re.Match[str]]] = {}
        # Runs through a name the file may make a sink (not yet told apart, see ``_SinkNames``):
        # confirmed only when one is paired with a decode.
        unconfirmed: set[int] = set()
        for run in sink.finditer(text):
            if not _starts_a_word(text, run.start(), before_sink) or (
                    script and _defines_a_method(text, run)):
                continue
            if named and names is not None and plain.match(text, run.start()) is None:
                # A head only this file's names make: the name must be that sink there.
                at = _span(idx, run.start(), run.end())[0]
                if names.kind_at(text, run.start(), run.group(), at, resolve=False) is None:
                    continue
                unconfirmed.add(run.start())
                # The match took the sink word inside it (`clock.setTimeout(s`): when the name
                # turns out to be no sink holder, that word is still read as the sink it names.
                inner = plain.search(text, run.start() + 1, run.end())
                if inner is not None and _starts_a_word(text, inner.start(), before_sink):
                    runs.setdefault(run.group(1), []).append(run)
                    run = inner
            runs.setdefault(run.group(1), []).append(run)
        starts = {name: [r.start() for r in found] for name, found in runs.items()}
        # A run through a name not yet told apart is checked only when a decode has it in reach,
        # and once: per name, ``skip[k]`` leads past the runs already found to be no sink (a
        # chain shortened as it is followed), ``sure`` holds the runs that are one.
        skip: dict[str, list[int]] = {}
        sure: set[int] = set()
        for m in decoded:
            found = runs.get(m.group(1))
            if not found:
                continue
            nxt = skip.get(m.group(1))
            if nxt is None:
                nxt = skip[m.group(1)] = list(range(len(found) + 1))
            k = bisect.bisect_left(starts[m.group(1)], m.end())
            while True:
                k = _skip_to(nxt, k)
                if k == len(found) or found[k].start() >= m.end() + _FLOW_REACH:
                    break
                run = found[k]
                if run.start() in sure or not (
                    run.start() in unconfirmed and names is not None
                ) or names.kind_at(
                    text, run.start(), run.group(), _span(idx, run.start(), run.end())[0],
                ) is not None:
                    sure.add(run.start())
                    break
                nxt[k] = k + 1
            if k == len(found) or found[k].start() >= m.end() + _FLOW_REACH:
                continue
            run = found[k]
            decode_span = _span(idx, m.start(), m.end())
            run_span = _span(idx, run.start(), run.end())
            if script and _declared_scope_closes_before(
                f, decode_span[0], m.group().split(None, 1)[0], run_span[0]
            ):
                # `function T(t){let n=atob(t)...}` and, after it, `n=>setTimeout(n,t)`: the `n`
                # the timer runs is not the decoded one. A later run is further out still.
                continue
            evidence.append(f.evidence_for_span(*decode_span))
            evidence.append(f.evidence_for_span(*run_span))
            if len(evidence) >= MAX_EVIDENCE_SCANNED:
                return evidence
    return evidence


def _skip_to(nxt: list[int], k: int) -> int:
    """The first index from ``k`` that ``nxt`` does not lead past (``nxt[i] == i``), each index
    on the way then led straight to it."""
    end = k
    while nxt[end] != end:
        end = nxt[end]
    while nxt[k] != end:
        nxt[k], k = end, nxt[k]
    return end


_JS_FLOW_SINK = re.compile(
    # `.call` / `.apply` / `.bind` run the same function with the code in a later argument:
    # `setTimeout.call(null, stage, 0)`.
    r"\(\s*[\w$.]{1,30}\s*,\s*eval\s*\)\s*\("
    r"|(?:eval|Function|setTimeout|setInterval)\s*(?:\.\s*(?:call|apply|bind)\s*)?"
    r"(?:\?\s*\.\s*)?\("
    r"|Reflect\s*\.\s*(?:apply|construct)\s*\("
    # Looked up on the global object by a quoted name: `globalThis["setTimeout"](stage, 0)`.
    r"|(?:globalThis|global|window|self)\s*\[\s*(?P<q>['\"`])"
    r"(?:eval|Function|setTimeout|setInterval)(?P=q)\s*\]\s*(?:\?\s*\.\s*)?\("
)
# The vm module's runners, on the module by its usual name or required right there:
# `vm.runInThisContext(stage)`, `require("vm").runInNewContext(stage, {})`, `new vm.Script(stage)`.
_JS_VM_SINK = re.compile(
    r"(?:vm|require\s*\(\s*['\"`](?:node:)?vm['\"`]\s*\))\s*\.\s*"
    r"(?:runInThisContext|runInNewContext|runInContext|compileFunction|Script)\s*\("
)
# The global object in front of a sink (`globalThis.setTimeout(stage, 0)`) is that same sink; any
# other owner (`clock.setTimeout`, `this.eval`) is a method of its own.
_JS_GLOBAL_OWNER = re.compile(r"(?:^|[^\w$.])(?:globalThis|global|window|self)\s*\??\.\s*$")


def _sink_starts(text: str, start: int) -> bool:
    """True if the sink matched at ``start`` is the global function itself: a word of its own, or
    a property of the global object."""
    return _starts_a_word(text, start, "_$.") or (
        _JS_GLOBAL_OWNER.search(text, max(0, start - 40), start) is not None
    )


# An identifier with a character written as an escape (`st\u0061ge`): JavaScript reads it as the
# plain name.
_JS_ESCAPED_IDENTIFIER = re.compile(r"(?:[\w$]|\\u[0-9A-Fa-f]{4}|\\u\{[0-9A-Fa-f]{1,6}\})+")
_JS_IDENTIFIER_ESCAPE = re.compile(r"\\u(?:([0-9A-Fa-f]{4})|\{([0-9A-Fa-f]{1,6})\})")


def _identifiers_unescaped(f: IndexedFile) -> tuple[str, str | None]:
    """The text of ``f`` with each escaped identifier in code written as its plain name, padded
    with spaces to its own length, so every offset is the original's: `st\\u0061ge = x` reads
    `stage      = x`. Strings, comments and regex literals are left as they are. Also the code
    view (``IndexedFile.c_code_view``) with the same names written out, when it had to be read
    (None when the file has no escape). Read once per file."""
    text = f.text
    if "\\u" not in text:
        return text, None
    cached = f.scanner_cache.get("obfuscation.identifiers_unescaped")
    if isinstance(cached, tuple):
        return cached
    found = f.scanner_cache["obfuscation.identifiers_unescaped"] = _write_identifiers(f)
    return found


def _write_identifiers(f: IndexedFile) -> tuple[str, str | None]:
    """``_identifiers_unescaped`` for a file with an escape in it."""
    text = f.text
    code = f.c_code_view()
    if "\\u" not in code:
        return text, code
    parts: list[str] = []
    code_parts: list[str] = []
    at = 0  # the text before this is in ``parts``
    read = 0  # the code before this has been read: each character once, so the cost is linear
    for escape in re.finditer(r"\\u", code):
        if escape.start() < read:
            continue  # inside a run already read, written out or not
        start = escape.start()
        while start > read and (code[start - 1].isalnum() or code[start - 1] in "_$"):
            start -= 1
        m = _JS_ESCAPED_IDENTIFIER.match(code, start)
        if m is None or "\\u" not in m.group():
            read = escape.end()
            continue
        read = m.end()
        plain = _JS_IDENTIFIER_ESCAPE.sub(
            lambda e: chr(min(int(e.group(1) or e.group(2), 16), 0x10FFFF)), m.group()
        )
        if not all(ch.isalnum() or ch in "_$" for ch in plain):
            continue  # not a name JavaScript accepts: left as written
        parts += [text[at : m.start()], plain.ljust(len(m.group()))]
        code_parts += [code[at : m.start()], plain.ljust(len(m.group()))]
        at = m.end()
    if not parts:
        return text, code
    parts.append(text[at:])
    code_parts.append(code[at:])
    return "".join(parts), "".join(code_parts)


def _declared_again(text: str, name: str) -> bool:
    """True when ``name`` is declared more than once in the file (`function T(`, `var T =`,
    `, T =` in a declaration list, a class): a bundle reuses one-letter names module by module, so
    a call to the name may be another function's. @budibase/server 3.38.1 bundles a base64 helper
    `T` and Leaflet's own `T` (bind), whose `setTimeout(T(this.fire, ...), 200)` read as the
    decode run by a timer (release sweep, 2026-11-23)."""
    n = re.escape(name)
    declared = re.compile(
        rf"\bfunction\s*\*?\s*{n}\s*\(|\b(?:var|let|const|class)\s+{n}\b|[,{{]\s*{n}\s*=(?!=)"
    )
    return len(list(islice(declared.finditer(text), 2))) > 1


_JS_ARROW_HEAD_END = re.compile(r"=>\s{0,5}\(?\s{0,5}$")


def _returning_function(flow: _DecodeFlow, start: int, held: tuple[str, int]) -> str | None:
    """The name of the function a decode at ``start`` is the result of when it is not written after
    a `return`: the body of an arrow (`const unpack = (s) => atob(s)`), or a local the function
    returns, alone or reshaped (`const raw = atob(s); return raw.split("").reverse().join("")`)."""
    text = flow.text
    function = flow._function_at(start)
    if function is None:
        return None
    name, _, close = function
    if _JS_ARROW_HEAD_END.search(text, max(close, start - 40), start):
        return name
    if held[1] < 0:
        return None
    local = re.compile(
        rf"\breturn\s{{1,5}}{re.escape(held[0])}(?![\w$]){_JS_COPY_CHAIN}"
        r"(?=[;}\n\r])"
    )
    ret = local.search(text, held[1], min(len(text), held[1] + _FLOW_REACH))
    if ret is None or flow._function_at(ret.start()) is None:
        return None
    return name if flow._function_at(ret.start())[0] == name else None


def _follow_decode_helpers(flow: _DecodeFlow) -> bool:
    """Fill ``flow.names`` with the functions that return a decode themselves, and the names a call
    to one of them is stored in; True when there is such a function. One hop only, unlike
    ``follow``: in a bundle, one-letter names chain a helper's decoded buffer through unrelated
    values (its length, a delay) into any timer a few thousand characters on."""
    text = flow.text
    helpers: dict[str, tuple[int, int]] = {}
    for start, end in flow.decodes:
        held = flow._holder(start)
        if held is None or len(helpers) >= _MAX_FLOW_NAMES:
            continue
        name = held[0] if held[1] == -1 else _returning_function(flow, start, held)
        if name is not None and not _declared_again(text, name):
            helpers.setdefault(name, (start, end))
    for name, origin in helpers.items():
        flow.names.setdefault(name, (-1, origin))
    for name, origin in helpers.items():
        for call in islice(_calls_to(text, name), _MAX_NAME_USES):
            for holder, since in flow.holders(call.start()):
                if since >= 0 and len(flow.names) < _MAX_FLOW_NAMES:
                    flow.names.setdefault(holder, (since, origin))
    return bool(helpers)


def _function_decoded_then_executed(index: FileIndex) -> list[Evidence]:
    """Evidence for a decode hidden in a helper function that returns it (`function unwrap(s) {
    return Buffer.from(s, "base64").toString(); }`), whose result a code sink then runs
    (`eval(unwrap(blob))`). The sink's arguments must read the function or a name that holds its
    result; a helper nothing evaluates stays quiet. The result may also reach the sink through a
    parameter of the function around it (`function go(s) { setTimeout(s, 0); }` called as
    `go(unwrap(blob))`). Escaped identifiers are read as their plain names."""
    evidence: list[Evidence] = []
    for f in index.select(suffixes=_JS_SUFFIXES):
        if not any(t in f.text for t in _JS_SINK_TOKENS + ("Reflect", "\\u")) or not any(
            t in f.text for t in _JS_SOURCE_TOKENS
        ):
            continue
        text, code = _identifiers_unescaped(f)
        if not any(t in text for t in _JS_SINK_TOKENS + ("Reflect",)):
            continue
        decodes = _js_decodes(f, text)
        if not decodes:
            continue

        def parse_view(f: IndexedFile = f, code: str | None = code) -> tuple[str, list]:
            return (_code_view(f) if code is None else code), f.c_regex_spans()

        flow = _DecodeFlow(
            text, decodes, reach=_FLOW_REACH, parse_view=parse_view, comment_at=f.in_c_comment
        )
        helpers = _follow_decode_helpers(flow)
        direct = _DirectRuns(f, flow, helpers)
        names = _sink_names(f)

        def in_code(
            pattern: re.Pattern[str], starts: Callable[[int], bool], f: IndexedFile = f,
            text: str = text,
        ) -> Iterator[re.Match[str]]:
            # Only a sink call in code uses up the cap: calls written in comments or strings in
            # front of the real one do not.
            return (
                m for m in pattern.finditer(text)
                if starts(m.start()) and _js_code_at(f, m.start())
            )

        def word(at: int, text: str = text) -> bool:
            return _starts_a_word(text, at, "_$.")

        sinks: list[tuple[re.Match[str], str]] = [
            (m, "fixed") for m in islice(
                in_code(_JS_FLOW_SINK, lambda at, text=text: _sink_starts(text, at)),
                _MAX_CODE_TRIES,
            )
        ]
        if "vm" in text:
            sinks += [(m, "vm") for m in islice(in_code(_JS_VM_SINK, word), _MAX_CODE_TRIES)]
        if names.pattern is not None:
            sinks += [
                (m, "named") for m in islice(in_code(names.pattern, word), _MAX_CODE_TRIES)
            ]
        for sink, source in sinks:
            at = sink.start()
            kind = "vm" if source == "vm" else None
            if source == "named":
                kind = names.kind_at(text, at, sink.group(), resolve=False)
                if kind is None:
                    continue
            origin = None
            if helpers:
                close = _balanced_end(text, sink.end())
                delay = _timer_delay(sink.group(), None if kind is None else kind == "timer")
                origin = flow.reaches_launch(at, sink.end(), close, executed=True, delay=delay)
            if origin is None:
                origin = direct.run_by(sink, kind)
            if origin is None:
                continue
            if source == "named" and names.kind_at(text, at, sink.group()) is None:
                continue  # a candidate name that is no sink here
            evidence.append(f.evidence_for_span(*origin))
            evidence.append(f.evidence_for_span(at, sink.end()))
            if len(evidence) >= MAX_EVIDENCE_SCANNED:
                return evidence
        # A sink handed over as a callback runs the value the chain in front of it gives it:
        # `Promise.resolve(atob(blob)).then(eval)`, `[stage].forEach(setTimeout)`. Every one is
        # read until the chains walked reach the budget: short decoys (`[].forEach(eval)`) in
        # front of the real one cost next to nothing.
        budget = _CHAIN_WALK_BUDGET
        walks: dict[int, tuple[int, int]] = {}
        pairs: dict[int, int] = {}
        for sink in names.callback.finditer(text):
            at = sink.start()
            if not _js_code_at(f, at):
                continue
            if f.in_c_string(at):
                # In a template literal (a `${...}` value or its text), which the parse view
                # blanks whole: the chain is read on the text.
                start, walked = _chain_walk(text, at)
            else:
                start, walked = _chain_walk(flow.parsed()[0], at, walks, pairs)
            budget -= max(0, walked - _FREE_CHAIN_WALK)
            if budget < 0:
                break
            if start >= at:
                continue
            read = direct.read
            origin = direct.receiver(start, at)
            budget -= max(0, direct.read - read - _FREE_CHAIN_WALK)
            if origin is None or not names.callback_sink(text, sink):
                continue
            evidence.append(f.evidence_for_span(*origin))
            evidence.append(f.evidence_for_span(at, sink.end()))
            if len(evidence) >= MAX_EVIDENCE_SCANNED:
                return evidence
    return evidence


# A code argument that is one name: `stage`, `globalThis.stage`, `...stage`, `(stage)`,
# `stage.toString()`.
_JS_NAME_ARGUMENT = re.compile(
    r"(?:\.\.\.)?\s*\(?\s*([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*\)?"
    r"(?:\s*\.\s*toString\s*\(\s*\))?"
)
_JS_CALLBACK = re.compile(r"=>|(?<![\w$])function(?![\w$])")
_JS_THIS_FIRST = re.compile(r"\.\s*(?:call|bind)\s*(?:\?\s*\.\s*)?\($")
_JS_ARRAY_SECOND = re.compile(r"\.\s*apply\s*(?:\?\s*\.\s*)?\($")
_JS_REFLECT_TARGET = re.compile(
    r"(?:(?:globalThis|global|window|self)\s*\.\s*)?(?:eval|Function|setTimeout|setInterval)"
)


def _top_level_parts(text: str, start: int, end: int) -> list[tuple[int, int]]:
    """The spans of the comma-separated parts of ``text[start:end]`` (an argument list or an
    array's elements), each without the commas of nested brackets or of strings."""
    parts: list[tuple[int, int]] = []
    depth, at, quote, i = 0, start, "", start
    while i < end:
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 1
            elif ch == quote:
                quote = ""
        elif ch in "'\"`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append((at, i))
            at = i + 1
        i += 1
    if text[at:end].strip():
        parts.append((at, end))
    return parts


# Words after which `[` opens an array literal, not an index: `return [x]`, `typeof [x]`.
_JS_LITERAL_AFTER = frozenset({
    "return", "typeof", "void", "in", "of", "yield", "await", "case", "new", "delete",
    "instanceof", "else", "do", "throw",
})
def _timer_delay(head: str, timer: bool | None = None) -> int | None:
    """The position of the delay among the arguments of the timer call ``head`` opens
    (`setTimeout(`, `setTimeout.call(`), or None for another sink or for `.apply`. ``timer``
    says whether the head is a timer when its name does not (a name the file gave one)."""
    if timer is None:
        timer = re.search(r"set(?:Timeout|Interval)", head) is not None
    if not timer or _JS_ARRAY_SECOND.search(head):
        return None
    return 2 if _JS_THIS_FIRST.search(head) else 1


def _top_level_question(text: str, start: int, end: int) -> int | None:
    """Where the `?` of a conditional expression stands at the top level of ``text[start:end]``
    (not `?.`, not `??`), or None."""
    depth, quote, i = 0, "", start
    while i < end:
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 1
            elif ch == quote:
                quote = ""
        elif ch in "'\"`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "?" and depth == 0:
            following = text[i + 1 : i + 2]
            if following == "?" or text[i - 1 : i] == "?":
                pass
            elif following == "." and not text[i + 2 : i + 3].isdigit():
                pass
            else:
                return i
        i += 1
    return None


def _not_run_spans(text: str, start: int, end: int) -> list[tuple[int, int]]:
    """The parts of a sink's arguments ``text[start:end]`` whose value is not the code run: the
    condition of a conditional expression (`c ? a : b` runs `a` or `b`), an index (`a[i]` runs
    the element). Anything else, a call, a `.bind` or an operator around a name included,
    still counts: the arguments of any `.bind` are read, whatever function it binds (a
    plain-looking `run.bind(null, code)` may run them through `eval` inside `run`)."""
    pairs: list[tuple[int, int]] = []
    stack: list[int] = []
    quote, i = "", start
    while i < end:
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 1
            elif ch == quote:
                quote = ""
        elif ch in "'\"`":
            quote = ch
        elif ch in "([{":
            stack.append(i)
        elif ch in ")]}" and stack:
            pairs.append((stack.pop(), i))
        i += 1
    spans = []
    for part_start, part_end in _top_level_parts(text, start, end):
        question = _top_level_question(text, part_start, part_end)
        if question is not None:
            spans.append((part_start, question))
    for opener, closer in pairs:
        before = text[max(start, opener - 200) : opener].rstrip()
        if text[opener] == "[":
            word = re.search(r"[A-Za-z_$][\w$]*$", before)
            if word is not None:
                # `a[i]`, `a.return[i]`; but `return [x]` is an array literal.
                index = (word.group() not in _JS_LITERAL_AFTER
                         or before[: word.start()].endswith("."))
            else:
                index = before.endswith("?.") or before[-1:] in (")", "]")
            if index:
                spans.append((opener + 1, closer))
    return spans


def _executed_view(
    text: str, start: int, end: int, delay: int | None = None, view: str | None = None
) -> tuple[str, list[tuple[int, int]]]:
    """``text[start:end]`` with the parts ``_not_run_spans`` finds blanked (same length), and
    those spans. ``delay`` is the position of a timer's delay among the arguments: a number of
    milliseconds, never run, so it is blanked too. The arguments are split on ``view`` (the
    text with comments, regex literals and string contents blanked, same offsets) when given, so
    a `?`, `[` or `,` written in a comment or a regex does not count."""
    structure = text if view is None else view
    spans = _not_run_spans(structure, start, end)
    if delay is not None:
        parts = _top_level_parts(structure, start, end)
        if len(parts) > delay:
            spans.append(parts[delay])
    if not spans:
        return text[start:end], spans
    # Nested spans overlap: count how many cover each character instead of blanking each span.
    cover = [0] * (end - start + 1)
    for s, e in spans:
        cover[s - start] += 1
        cover[e - start] -= 1
    chars, depth = list(text[start:end]), 0
    for k, ch in enumerate(chars):
        depth += cover[k]
        if depth and ch != "\n":
            chars[k] = " "
    return "".join(chars), spans


def _elements(text: str, span: tuple[int, int]) -> list[tuple[int, int]]:
    """The elements of an array literal at ``span``, or the span itself for any other value."""
    start, end = span
    while start < end and text[start].isspace():
        start += 1
    while end > start and text[end - 1].isspace():
        end -= 1
    if text[start : start + 1] == "[" and text[end - 1 : end] == "]":
        return _top_level_parts(text, start + 1, end - 1)
    return [span]


class _DirectRuns:
    """A decode written in place (no helper function) whose value a code sink runs: the decode
    is the code argument itself (`setTimeout.call(null, atob(blob), 0)`), or that argument is a
    name the decoded value was given (`stage = atob(blob)`, `[stage] = [atob(blob)]`, `with
    ({ stage: atob(blob) })`, `catch (stage)` after `throw atob(blob)`), there or through a
    parameter of the function around the sink.

    Only the argument the sink runs as code counts: a timer's first argument (after `this` for
    `.call`, in the array for `.apply`), any argument of the Function constructor, the arguments
    `Reflect.apply` gives eval, the Function constructor or a timer. A decoded value used inside
    a callback written there, or as a timer's delay, is not run. The name read at the sink is
    another variable when the scope of its declaration (`let n = atob(t)` in a function) has
    closed, or when a function, an arrow function or a block around the sink declares it again (a
    bundle reuses one-letter names everywhere)."""

    def __init__(self, f: IndexedFile, flow: _DecodeFlow, helpers: bool = False) -> None:
        self.f, self.flow, self.text = f, flow, flow.text
        self.helpers = helpers  # the flow knows functions that return a decode
        # name -> [(held from, the decode, (var | let | const, where) when declared there)]
        self.held: dict[str, list[tuple[int, tuple[int, int], tuple[str, int] | None]]] = {}
        count = 0
        for start, end in flow.decodes:
            target = flow._holder(start)
            for name, since in flow.holders(start):
                if since < 0 or count >= _MAX_FLOW_NAMES:
                    continue
                declared = flow._declaration(start) if target and name == target[0] else None
                self.held.setdefault(name, []).append((since, (start, end), declared))
                count += 1
        # A name given the result of a function that returns a decode (`stage = unwrap(blob)`).
        for name, (since, origin) in list(flow.names.items()):
            if since >= 0:
                declared = flow._declaration(since - 1)
                self.held.setdefault(name, []).append((since, origin, declared))
        self._shadows: _Shadows | None = None
        self._shadows_read = False
        self._brackets: tuple[_Shadows | None] | None = None
        self._plain_code: str | None = None
        self._declared_at: dict[str, list[int]] = {}
        self._heads: dict[int, re.Match[str]] | None = None
        # Callback parameters not yet read: name -> [(held from, receiver start, receiver end)].
        self._pending: dict[str, list[tuple[int, int, int]]] = {}
        # receiver start -> (end read up to, the decode written in it, the names it reads, the
        # decode it gave there); the starts in order
        self._receivers: dict[
            int, tuple[int, tuple[int, int] | None, set[str], tuple[int, int] | None]
        ] = {}
        self._starts: list[int] = []
        self.read = 0  # characters the receivers read
        # The decode forms and the atob alias calls (``_alias_calls``), when first needed.
        self._sources: list[re.Pattern[str]] | None = None
        self._aliases: tuple[
            list[str], re.Pattern[str] | None, list[tuple[int, int]], bool
        ] = ([], None, [], True)
        if self.held:
            self._decoded_again()
        if self.held or flow.decodes:
            self._callback_parameters()

    def _decoded_again(self) -> None:
        """Hold the names a held value lands in after a second decoder turns it into text: the
        bytes of a base64 decode read by a TextDecoder (`stage = new TextDecoder().decode(bytes)`),
        `decodeURIComponent(escape(raw))`, `String.fromCharCode(...bytes)`, `buf.toString()`."""
        text, flow = self.text, self.flow
        held = set(sorted(self.held)[:_MAX_FLOW_NAMES])
        decoders = [_JS_REDECODER]
        if "TextDecoder" in text:
            named = [m.group(1) for m in _JS_TEXT_DECODER_BINDING.finditer(text)]
            if named:
                decoders.append(
                    re.compile(rf"(?<![\w$.])(?:{_names(named)})\s*\.\s*decode\s*\(")
                )
        # (where the decoder call starts, the names it decodes)
        calls: list[tuple[int, set[str]]] = [
            (m.start(), _expression_names(text[m.end() : _balanced_end(text, m.end())]))
            for decoder in decoders
            for m in islice(decoder.finditer(text), _MAX_CODE_TRIES)
        ]
        # `buf.toString(` decodes the name in front of it: found by its literal tail, then that
        # name read back (a pattern led by the names is tried at every offset of the file).
        for m in islice(_JS_TO_STRING.finditer(text), _MAX_CODE_TRIES):
            receiver = _JS_ASSIGNED_NAME.search(text, max(0, m.start() - 64), m.start())
            if receiver is not None and receiver.group(1) in held:
                calls.append((receiver.start(1), {receiver.group(1)}))
        for at, read in calls:
            if self.f.in_c_comment(at) or self.f.in_c_string(at):
                continue
            origin = self._held_origin(read, at)
            if origin is None:
                continue
            target = flow._holder(at)
            for name, since in flow.holders(at):
                if since >= 0 and name not in self.held:
                    declared = flow._declaration(at) if target and name == target[0] else None
                    self.held[name] = [(since, origin, declared)]

    def _callback_parameters(self) -> None:
        """Hold the parameter of a callback that a promise or array method calls with a decoded
        value: `Promise.resolve(atob(blob)).then((stage) => eval(stage))`. What the method is
        called on is read only when a sink reads the parameter (``_held_origin``): a bundle
        passes thousands of callbacks, and reading each receiver pairs the file's brackets."""
        view = self.flow.parsed()[0]
        # Every callback is read until the chains walked reach the budget (see the callback sinks
        # in ``_function_decoded_then_executed``).
        budget = _CHAIN_WALK_BUDGET
        walks: dict[int, tuple[int, int]] = {}
        pairs: dict[int, int] = {}
        for m in _JS_CALLBACK_PARAMETER.finditer(view):
            start, walked = _chain_walk(view, m.start(), walks, pairs)
            budget -= max(0, walked - _FREE_CHAIN_WALK)
            if budget < 0:
                break
            if start >= m.start():
                continue
            name = next(g for g in m.groups() if g)
            since = m.end()  # an arrow's expression body starts after it
            if m.group(3):
                opener = view.rfind("(", m.start(), m.start(3))
                since = _balanced_end(view, opener + 1) + 1
                budget -= max(0, since - opener - _FREE_CHAIN_WALK)
            body = _skip_space(view, since)
            if view.startswith("{", body):
                since = body + 1  # inside the block, so the block's parameter is this one
            self._pending.setdefault(name, []).append((since, start, m.start()))

    def receiver(self, start: int, end: int) -> tuple[int, int] | None:
        """The decode the expression ``text[start:end]`` (what a `.then(` or `.forEach(` is called
        on) holds or resolves to: one written in it (`Promise.resolve(atob(blob))`, `new
        Promise((r) => r(atob(blob)))`) or a name holding one (`[stage]`).

        The callbacks of one long chain share its start: what was read of the chain for an
        earlier callback (up to its `.`, outside any string) is kept, and only the rest is read.
        A receiver read earlier that lies inside this one (`f(f(x).then(eval)).then(eval)`) is
        not read again: its answer stands for its span (a name it reads that is given a decoded
        value only later is given it in what is read here). ``read`` counts the characters
        read, for the caller's budget."""
        seen, inline, names, _ = self._receivers.get(start, (start, None, set(), None))
        if end < seen:
            seen, inline, names = start, None, set()
        if inline is None:
            for a, b, known in self._unread(start, seen, end):
                if known is not None:
                    inline = known
                    break
                # A decode call may begin before the earlier end and run past it.
                inline = self._decode_in(max(start, a - _MAX_DECODE_CALL), b)
                if inline is not None:
                    break
                names.update(_expression_names(self.text[a:b]))
                self.read += b - a
        answer = inline if inline is not None else self._held_origin(names, end)
        if answer is None and self.helpers:
            answer = self.flow.held_by(names, end)
        if start not in self._receivers:
            bisect.insort(self._starts, start)
        self._receivers[start] = (max(seen, end), inline, names, answer)
        return answer

    def _unread(
        self, start: int, seen: int, end: int
    ) -> Iterator[tuple[int, int, tuple[int, int] | None]]:
        """The parts of ``text[seen:end]`` (the receiver from ``start``) to read, each with None,
        and the receivers read earlier inside it that found a decode, each with that decode;
        a receiver that found none is passed over."""
        i = seen
        while i < end:
            k = bisect.bisect_left(self._starts, i)
            if k < len(self._starts) and self._starts[k] == start:
                k += 1
            inner = self._starts[k] if k < len(self._starts) else end
            inner_end, _, _, answer = self._receivers.get(inner, (end + 1, None, None, None))
            if inner >= end or inner_end > end or inner_end <= inner:
                yield i, end, None
                return
            if inner > i:
                yield i, inner, None
            if answer is not None:
                yield inner, inner_end, answer
            i = inner_end

    def _decode_in(
        self, start: int, end: int, skipped: Sequence[tuple[int, int]] = ()
    ) -> tuple[int, int] | None:
        """The first decode written in ``text[start:end]`` outside the ``skipped`` spans. One the
        file's list of decodes does not hold (it keeps the first 200, and 64 calls of each atob
        alias: decoys in front of the real one use them up) is read in the span itself, in
        every form the list knows."""
        inline = self.flow.decode_in(start, end, skipped)
        if inline is not None:
            return inline
        text = self.text
        if self._sources is None:  # read once: a search of the whole text per call adds up
            self._sources = _decode_sources(text)
            self._aliases = _alias_calls(self.f, text) if "atob" in text else ([], None, [], True)
        aliases = self._aliases
        if len(self.flow.decodes) < _MAX_CODE_TRIES and aliases[3]:
            return None  # the list holds every decode of the file
        found: list[tuple[int, int]] = []
        for pattern in self._sources:
            for m in pattern.finditer(text, start, end):
                if not any(s <= m.start() < e for s, e in skipped) and _decode_in_code(
                    self.f, text, m
                ):
                    found.append((m.start(), m.end()))
                    break
        if aliases[1] is not None:
            for m in aliases[1].finditer(text, start, end):
                if (
                    not any(s <= m.start() < e for s, e in skipped)
                    and _starts_a_word(text, m.start(), "_$.")
                    and _js_code_at(self.f, m.start())
                ):
                    found.append((m.start(), m.end()))
                    break
        return min(found) if found else None

    def run_by(self, sink: re.Match[str], kind: str | None = None) -> tuple[int, int] | None:
        """The decode whose value ``sink`` runs as code, if any. Arguments are split on the
        parse view (comments, regex literals and string contents blanked). ``kind`` is what a
        sink the file named itself runs (see ``_SinkNames``)."""
        text, view = self.text, self.flow.parsed()[0]
        arguments = self._code_arguments(sink, kind)
        for span in arguments:
            origin = self._value(span, sink.start())
            if origin is not None:
                return origin
        # A parameter is a plain name: with none in the code arguments (a callback, `t.cb`), no
        # function around the sink is read (finding a long one pairs the file's brackets).
        if not any(
            (m := _JS_NAME_ARGUMENT.fullmatch(view[s:e].strip())) and "." not in m.group(1)
            for s, e in arguments
        ):
            return None
        function = self.flow._function_at(sink.start()) or self._long_function_at(sink.start())
        if function is None:
            return None
        name, params, params_close = function
        parameters = [
            m.group(1) if (m := _JS_NAME_ARGUMENT.fullmatch(view[s:e].strip())) else ""
            for s, e in _top_level_parts(view, params, params_close)
        ]
        for s, e in arguments:
            m = _JS_NAME_ARGUMENT.fullmatch(view[s:e].strip())
            if m is None or m.group(1) not in parameters:
                continue
            position = parameters.index(m.group(1))
            for call in islice(_calls_to(text, name), _MAX_NAME_USES):
                if call.end() == params:  # the declaration itself
                    continue
                given = _top_level_parts(view, call.end(), _balanced_end(text, call.end()))
                if position < len(given):
                    origin = self._value(given[position], call.start())
                    if origin is not None:
                        return origin
        return None

    def _long_function_at(self, offset: int) -> tuple[str, int, int] | None:
        """``_DecodeFlow._function_at`` for a function body longer than it reads: the innermost
        function body around ``offset``, found on the bracket table, when it is a named function
        (`function go(code) {`, `const go = (code) => {`)."""
        shadows = self._table(brackets_only=True)
        if shadows is None or not shadows.opens:
            return None
        code = shadows.code
        block = shadows._around(offset)
        while block >= 0 and code[shadows.opens[block]] != "{":
            block = shadows.parent[block]
        if block < 0 or not _opens_function_body(code, shadows.opens[block]):
            return None
        i = shadows.opens[block] - 1
        while i >= 0 and code[i].isspace():
            i -= 1
        if code[i - 1 : i + 1] == "=>":
            i -= 2
            while i >= 0 and code[i].isspace():
                i -= 1
        params = shadows._around(i) if code[i : i + 1] == ")" else -1
        if params < 0 or shadows.closes[params] != i:
            return None
        if self._heads is None:
            self._heads = {m.end() - 1: m for m in self.flow.functions}
        head = self._heads.get(shadows.opens[params])
        if head is None:
            return None
        return head.group(1) or head.group(2), head.end(), i

    def _table(self, *, brackets_only: bool = False) -> _Shadows | None:
        """The file's bracket and declaration table (None where its lexer may misread); with
        ``brackets_only`` the bracket pairs alone, read faster, unless the full table is read."""
        if brackets_only and not self._shadows_read:
            if self._brackets is None:
                view = _bracket_view(self.f)
                self._brackets = (
                    _Shadows(view[0], brackets_only=True) if view is not None else None,
                )
            return self._brackets[0]
        if not self._shadows_read:
            self._shadows_read = True
            view = _bracket_view(self.f)
            if view is not None:
                self._shadows = _Shadows(*view)
        return self._shadows

    def _code_arguments(
        self, sink: re.Match[str], kind: str | None = None
    ) -> list[tuple[int, int]]:
        text, head = self.text, sink.group()
        view = self.flow.parsed()[0]
        parts = _top_level_parts(view, sink.end(), _balanced_end(text, sink.end()))
        if kind is not None:
            if _JS_THIS_FIRST.search(head):
                parts = parts[1:]
            elif _JS_ARRAY_SECOND.search(head):
                parts = _elements(view, parts[1]) if len(parts) > 1 else []
            return parts if kind == "function" else parts[:1]
        if head.startswith("Reflect"):
            # Only a code sink as the target: `Reflect.apply(handler, ctx, [data])` runs nothing.
            at = 2 if "apply" in head else 1
            if len(parts) <= at or not _JS_REFLECT_TARGET.fullmatch(text[slice(*parts[0])].strip()):
                return []
            return _elements(view, parts[at])
        if _JS_THIS_FIRST.search(head):
            parts = parts[1:]
        elif _JS_ARRAY_SECOND.search(head):
            parts = _elements(view, parts[1]) if len(parts) > 1 else []
        return parts if "Function" in head else parts[:1]

    def _value(self, span: tuple[int, int], before: int) -> tuple[int, int] | None:
        """The decode whose value the argument at ``span``, read by code at ``before``, is built
        from: the decode itself or a name holding it, anywhere in the argument (`stage`,
        `stage + ""`, `` `${stage}` ``). A function written there (`() => use(stage)`) is what
        runs, not the value."""
        start, end = span
        view = self.flow.parsed()[0]
        if _JS_CALLBACK.search(view, start, end):
            return None
        piece, skipped = _executed_view(self.text, start, end, view=view)
        inline = self._decode_in(start, end, skipped)
        if inline is not None:
            return inline
        return self._held_origin(_expression_names(piece), before)

    def _held_origin(self, read: set[str], before: int) -> tuple[int, int] | None:
        """The decode one of the names ``read`` by code at ``before`` holds there, if any."""
        read = read | {g.group(1) for name in read if (g := _JS_GLOBAL_PROPERTY.fullmatch(name))}
        for name in sorted(read & self._pending.keys()):
            # The receiver resolved below can read a later name of this set and resolve it
            # first (nested arrow callbacks that reuse `a` and `b`); then nothing is left here.
            for since, start, end in self._pending.pop(name, ()):
                origin = self.receiver(start, end)
                if origin is not None:
                    self.held.setdefault(name, []).append((since, origin, None))
        for candidate in sorted(read & self.held.keys()):
            for since, origin, declared in self.held[candidate]:
                if not since < before:
                    continue
                if declared is not None and self._scope_closed(declared, before):
                    continue
                if before > since + _FLOW_REACH and not (
                    self._held_far(candidate, declared, before) if declared is not None
                    else self._assigned_far(candidate, since, before)
                ):
                    continue
                if not self._redeclared(candidate, since, before):
                    return origin
        return None

    def _assigned_far(self, name: str, since: int, use: int) -> bool:
        """``_held_far`` for a name given the value after its declaration (`let stage; stage =
        atob(blob)`): the file declares it once, before the assignment, and both the assignment
        and the read at ``use`` are that variable."""
        shadows = self._table()
        if shadows is None or not shadows.opens:
            return False
        places = self._declarations(name, shadows.code)
        if len(places) != 1 or places[0] >= since:
            return False
        declared = ("let", places[0])
        return self._held_far(name, declared, since) and self._held_far(name, declared, use)

    def _declarations(self, name: str, code: str) -> list[int]:
        """Where ``code`` declares ``name`` (`var`/`let`/`const`/`class`/`function`, a
        destructuring declaration, a later name of a declaration list), in file order."""
        places = self._declared_at.get(name)
        if places is None:
            n = re.escape(name)
            places = self._declared_at[name] = [m.start() for m in re.finditer(
                rf"(?<![\w$.])(?:(?:var|let|const|class)\s+|function\s*\*?\s*){n}(?![\w$])"
                rf"|(?<![\w$.])(?:var|let|const)\s*[\[{{][^;=]{{0,200}}?(?<![\w$.]){n}(?![\w$])"
                rf"|,\s*{n}\s*=(?![=>])",
                code,
            )]
        return places

    def _held_far(self, name: str, declared: tuple[str, int] | None, use: int) -> bool:
        """True if ``name``, declared at ``declared`` and read at ``use`` more than
        ``_FLOW_REACH`` characters on, is still that variable: no block around ``use`` that does
        not hold the declaration declares the name again (a `var`, `let`, `const`, `function` or
        `class` of that name in it, or the name in its function's parameters or its `for` or
        `catch` header), and no arrow function right before ``use`` takes it as a parameter.
        Only a name given the value in its own declaration, and only on the bracket table: with
        no table, distance alone keeps a read in a bundle's other module from counting."""
        shadows = self._table() if declared is not None else None
        if shadows is None or not shadows.opens:
            return False
        at = declared[1]
        if self._arrow_parameter(name, max(at, use - _MAX_DECLARATION_CHARS), use):
            return False
        code = shadows.code
        places = self._declarations(name, code)
        block = shadows._around(use)
        while block >= 0 and not shadows.opens[block] <= at <= shadows.closes[block]:
            opener = shadows.opens[block]
            if code[opener] == "{":
                low = self._head_start(shadows, opener)
                k = bisect.bisect_left(places, low)
                if k < len(places) and places[k] <= shadows.closes[block]:
                    return False
                if low < opener and re.search(
                    rf"(?<![\w$.]){re.escape(name)}(?![\w$])", code[low:opener]
                ):
                    return False
            block = shadows.parent[block]
        return True

    @staticmethod
    def _head_start(shadows: _Shadows, brace: int) -> int:
        """Where the head that declares names for the block at ``brace`` starts: the parameter
        list of a function, an arrow's single parameter, a `for (...)` or `catch (...)` header;
        ``brace`` itself for any other block (`if (x) {` declares nothing)."""
        code = shadows.code
        i = brace - 1
        while i >= 0 and code[i].isspace():
            i -= 1
        arrow = code[i - 1 : i + 1] == "=>"
        if arrow:
            i -= 2
            while i >= 0 and code[i].isspace():
                i -= 1
        if code[i : i + 1] != ")":
            word = _JS_CALLEE_END.search(code, max(0, i - 60), i + 1)
            return word.start(1) if arrow and word is not None else brace
        params = shadows._around(i)
        if params < 0 or shadows.closes[params] != i:
            return brace
        opener = shadows.opens[params]
        word = _JS_CALLEE_END.search(code, max(0, opener - 60), opener)
        if not arrow and word is not None and word.group(1) in (
            "if", "while", "switch", "with", "return", "typeof", "await", "yield", "do", "else",
        ):
            return brace
        if not arrow and word is None:
            return brace  # `(...) {` with no name or keyword before it: not a head
        return opener

    def _scope_closed(self, declared: tuple[str, int], before: int) -> bool:
        """``_declared_scope_closes_before`` with the file's code view read once."""
        if self._plain_code is None:
            self._plain_code = _plain_code_view(self.f)
        if not self._plain_code:
            return False
        kind, at = declared
        return _declared_scope_closes_before(self.f, at, kind, before, self._plain_code)

    def _redeclared(self, name: str, since: int, use: int) -> bool:
        """True if ``name`` read at ``use`` is declared again around it after ``since``: a
        parameter of an arrow function or a function, a block's `let` / `const`."""
        if self._arrow_parameter(name, max(since, use - _FLOW_REACH), use):
            return True
        shadows = self._table()
        return shadows is not None and shadows.redeclared(name, since, use)

    def _arrow_parameter(self, name: str, since: int, use: int) -> bool:
        """True if an arrow function between ``since`` and ``use`` takes ``name`` as a parameter
        and its body, a block or a single expression (`n => setTimeout(n, t)`), holds ``use``."""
        text = self.text
        for arrow in islice(re.finditer("=>", text[since:use]), _MAX_NAME_USES):
            at = since + arrow.start()
            head = text[max(since, at - _MAX_DECLARATION_CHARS) : at].rstrip()
            if head.endswith(")"):
                depth, opener = 0, -1
                for i in range(len(head) - 1, -1, -1):
                    if head[i] == ")":
                        depth += 1
                    elif head[i] == "(":
                        depth -= 1
                        if depth == 0:
                            opener = i
                            break
                params = _JS_PLAIN_IDENTIFIER.findall(head[opener + 1 : -1]) if opener >= 0 else []
            else:
                last = _JS_MEMBER_OBJECT.search(head[-100:])
                params = [last.group()] if last is not None else []
            if name in params and _balanced_end(text, at + 2, statement=True) > use:
                return True
        return False


def _view(f: IndexedFile) -> tuple[str, Sequence[int] | None]:
    """The text a JavaScript file is read in, with spliced string literals joined, and the map
    back to the source (None when it is the source itself)."""
    if f.suffix in _JS_SUFFIXES:
        folded = f.concat_folded_or_none()
        if folded is not None:
            return folded
    return f.text, None


def _span(idx: Sequence[int] | None, start: int, end: int) -> tuple[int, int]:
    return (start, end) if idx is None else original_span(idx, start, end)


def _one_head(names: list[str]) -> list[str]:
    """``names`` as one call head of an alternation (none for no names)."""
    return [f"(?:{_names(names)})"] if names else []


def _sink_aliases(f: IndexedFile, text: str) -> list[str]:
    """The names ``f`` binds once, and to a code sink: a call through one is that sink."""
    if f.suffix in _PY_SUFFIXES:
        if not any(t in text for t in _PY_SINK_TOKENS):
            return []
        names = [m.group(1) for m in _PY_SINK_BINDING.finditer(text)]
    else:
        if not any(t in text for t in ("eval", "Function", "constructor", "runIn", "compileFunc")):
            return []
        names = [
            m.group(1) for m in _JS_SINK_BINDING.finditer(text)
            if _starts_a_word(text, m.start(), "_$")
        ]
    if not names:
        return []
    once = assigned_once(f.text, f.suffix)
    return [n for n in names if n in once]


# --- Names a JavaScript file gives a code sink or the global object -----------------------------
_JS_SINK_WORD = r"(?:eval|Function|setTimeout|setInterval)"
_JS_QUOTED_SINK = r"\[\s*['\"`]" + _JS_SINK_WORD + r"['\"`]\s*\]"
_JS_GLOBAL_WORD = r"(?:globalThis|global|window|self)"
# A code sink written as a value, not called: `setTimeout`, `window.eval`, `globalThis["eval"]`.
_JS_SINK_REF = (
    rf"(?:{_JS_GLOBAL_WORD}\s*(?:(?:\?\s*)?\.\s*{_JS_SINK_WORD}|(?:\?\s*\.\s*)?{_JS_QUOTED_SINK})"
    rf"|{_JS_SINK_WORD})(?![\w$])"
)
# What may close the value of a binding: a block comment, then the end of the statement.
_JS_BINDING_END = r"\s*(?:/\*[^*]{0,120}\*/\s*)?(?=[;,\n\r])"
# What may stand between a sink's name and its arguments.
_JS_CALL_TAIL = r"\s*(?:\.\s*(?:call|apply|bind)\s*)?(?:\?\s*\.\s*)?\("
_JS_SINK_KINDS = {
    "eval": "eval", "Function": "function", "setTimeout": "timer", "setInterval": "timer",
}
# `const t = setTimeout`, `let run = window["eval"]`, `const t = setTimeout.bind(window)`, also
# in parentheses (`const t = (setTimeout)`) and given later (`let t; t = setTimeout`).
_JS_SINK_REF_BINDING = re.compile(
    r"=(?<![=!<>]=)\s*(\(\s*)?(" + _JS_SINK_REF
    + r")(?(1)\s*\))(?:\s*\.\s*bind\s*\([^()\n]{0,60}\))?" + _JS_BINDING_END
)
# The name an `=` at the end of the text gives a value to: `const t =`, `t =` (not `o.t =`).
_JS_ASSIGNED_NAME = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]{0,60})\s*\Z")
# `const [t] = [setTimeout]`, `let [a, t] = [x, eval]`: names and values matched by position.
_JS_ARRAY_BINDING = re.compile(
    r"(?:const|let|var)\s*\[([^\[\]=;]{1,200})\]\s*=\s*\[([^\[\]=;]{1,200})\]"
)
# A copy of a name: `const u = t` (read where `t` is a name bound to a sink).
_JS_NAME_COPY = re.compile(r"=(?<![=!<>]=)\s*([A-Za-z_$][\w$]{0,60})" + _JS_BINDING_END)


def _assigned_name(text: str, eq: int) -> str | None:
    """The plain name the `=` at ``eq`` assigns to (`t = ...`, `let t = ...`), or None for a
    member, an index or a compound operator."""
    m = _JS_ASSIGNED_NAME.search(text, max(0, eq - 64), eq)
    if m is None or m.group(1) in ("const", "let", "var", "return", "typeof"):
        return None
    return m.group(1)
# A global the file defines as a code sink: `Object.defineProperty(globalThis, "run", { value:
# setTimeout })`, `Reflect.set(globalThis, "run", eval)`, `globalThis.run = setTimeout`.
_JS_GLOBAL_SINK_DEFINE = re.compile(
    rf"(?:Object|Reflect)\s*\.\s*defineProperty\s*\(\s*{_JS_GLOBAL_WORD}\s*,\s*"
    rf"['\"`]([A-Za-z_$][\w$]{{0,60}})['\"`]\s*,\s*\{{\s*value\s*:\s*({_JS_SINK_REF})"
    rf"|Reflect\s*\.\s*set\s*\(\s*{_JS_GLOBAL_WORD}\s*,\s*['\"`]([A-Za-z_$][\w$]{{0,60}})['\"`]"
    rf"\s*,\s*({_JS_SINK_REF})"
    rf"|{_JS_GLOBAL_WORD}\s*(?:\.\s*([A-Za-z_$][\w$]{{0,60}})|\[\s*['\"`]([A-Za-z_$][\w$]{{0,60}})"
    rf"['\"`]\s*\])\s*=\s*({_JS_SINK_REF})\s*(?=[;,\n\r])"
)
_JS_SINK_ASSIGNED = re.compile(r"=\s*" + _JS_SINK_REF + r"\s*[;,\n\r]")
# Cheap gates (each led by a literal): a call that defines a name on the global object, and the
# vm module named in a string.
_JS_GLOBAL_DEFINE_CALL = re.compile(
    rf"defineProperty\s*\(\s*{_JS_GLOBAL_WORD}\s*,|Reflect\s*\.\s*set\s*\("
)
_JS_VM_NAMED = re.compile(r"['\"`](?:node:)?vm['\"`]")
# The vm module under a name of the file's choosing, and its runners taken out of it.
_JS_VM_MODULE = r"require\s*\(\s*['\"`](?:node:)?vm['\"`]\s*\)"
_JS_VM_BINDING = re.compile(
    rf"(?:const|let|var)\s+([A-Za-z_$][\w$]{{0,60}})\s*=\s*{_JS_VM_MODULE}"
    r"|import\s+(?:\*\s*as\s+)?([A-Za-z_$][\w$]{0,60})\s+from\s*['\"](?:node:)?vm['\"]"
)
_JS_VM_DESTRUCTURE = re.compile(
    rf"(?:const|let|var)\s*\{{([^{{}}]{{1,300}})\}}\s*=\s*{_JS_VM_MODULE}"
    r"|import\s*\{([^{}]{1,300})\}\s*from\s*['\"](?:node:)?vm['\"]"
)
_JS_IMPORT_ITEM = re.compile(r"([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?")
_JS_VM_RUNNERS = frozenset({
    "runInThisContext", "runInNewContext", "runInContext", "compileFunction", "Script",
})
_JS_VM_RUNNER_WORD = r"(?:runInThisContext|runInNewContext|runInContext|compileFunction|Script)"
# A sink called on some object (`root.setTimeout(`, `g["eval"](`): the object is read in front.
_JS_OWNED_SINK = re.compile(rf"(?:\.\s*{_JS_SINK_WORD}(?![\w$])|{_JS_QUOTED_SINK}){_JS_CALL_TAIL}")
# The same sink read as a value to give a name (`var f = root.setTimeout;`).
_JS_OWNED_SINK_READ = re.compile(
    rf"(?:\.\s*{_JS_SINK_WORD}(?![\w$])|{_JS_QUOTED_SINK}){_JS_BINDING_END}"
)
# The same sink handed over as the last argument, a promise's callback (`.then(root.eval)`).
_JS_OWNED_SINK_ARGUMENT = re.compile(
    rf"(?:\.\s*{_JS_SINK_WORD}(?![\w$])|{_JS_QUOTED_SINK})\s*(?=\))"
)
# A sink key renamed in an object pattern: `{ setTimeout: t }`.
_JS_SINK_KEY = re.compile(rf"{_JS_SINK_WORD}\s*:")
# The word comes first and the boundary before it is checked after it (each lookbehind can hold
# for one word only), so the regex engine skips to the letters a sink word starts with.
_JS_SINK_KEY_RENAME = re.compile(
    rf"({_JS_SINK_WORD})(?<![\w$.]eval)(?<![\w$.]Function)(?<![\w$.]setTimeout)"
    rf"(?<![\w$.]setInterval)\s*:\s*([A-Za-z_$][\w$]{{0,60}})\s*(?=[,}}])"
)
_JS_FUNCTION_HEAD = re.compile(r"(?<![\w$.])function\s*\*?\s*[\w$]*\s*\(")
_JS_ARROW_HEAD = re.compile(r"\)\s*=>")
_JS_HEAD_BEFORE = re.compile(r"(?<![\w$.])(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)?\s*$")
_JS_BOUND_BEFORE = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?$")
_JS_GLOBAL_VALUE_WORDS = frozenset({
    "this", "globalThis", "global", "window", "self", "typeof", "undefined", "void",
})
_JS_IDENT_AT = re.compile(r"[A-Za-z_$][\w$]*")
_MAX_OWNER_CANDIDATES = 16
_MAX_FUNCTION_HEADS = 4000
# The array and promise methods that call their callback with a value: the resolved value, the
# rejection, an element.
_JS_CALLBACK_METHODS = r"(?:then|catch|forEach|map|flatMap|filter|some|every|find|findIndex)"
_JS_CALLBACK_REFS = (
    _JS_SINK_REF, r"\(\s*0\s*,\s*eval\s*\)", r"vm\s*\.\s*runIn(?:This|New)Context(?![\w$])"
)


def _callback_sink(refs: Sequence[str]) -> re.Pattern[str]:
    """A code sink handed to a promise or array method as its callback: `.then(eval)`,
    `.forEach(setTimeout)`, also bound (`.then(eval.bind(null))`) or as the rejection handler
    (`.then(null, eval)`). The method calls it with the value, so the sink runs that value."""
    return re.compile(
        rf"\.\s*(?:{_JS_CALLBACK_METHODS}\s*\(\s*"
        rf"|then\s*\(\s*(?:null|undefined|void\s+0|[\w$.]{{1,60}})\s*,\s*)"
        rf"(?:{'|'.join(refs)})(?:\s*\.\s*bind\s*\([^()]{{0,60}}\))?\s*(?=[,)])"
    )


_JS_CALLBACK_SINK = _callback_sink(_JS_CALLBACK_REFS)
# What stands before the callback in those calls: the method, and for `.then` a first handler.
_JS_CALLBACK_LEADS = (
    re.compile(rf"\.\s*{_JS_CALLBACK_METHODS}\s*\(\s*"),
    re.compile(r"\.\s*then\s*\(\s*(?:null|undefined|void\s+0|[\w$.]{1,60})\s*,\s*"),
)
# The first parameter of a callback given to one of those methods: `(stage) =>`, `stage =>`,
# `function (stage)`, the first item of an array it destructures (`([stage]) =>`, the value of
# `Promise.all([...])`), and the element a `reduce` callback is given second (`(_, stage) =>`).
_JS_CALLBACK_PARAMETER = re.compile(
    rf"\.\s*{_JS_CALLBACK_METHODS}\s*\(\s*(?:async\s*)?"
    r"(?:\(\s*([A-Za-z_$][\w$]{0,60})\s*(?:,[^()]{0,100})?\)\s*=>"
    r"|([A-Za-z_$][\w$]{0,60})\s*=>"
    r"|function\s*\*?\s*[\w$]*\s*\(\s*([A-Za-z_$][\w$]{0,60})\s*[,)]"
    r"|\(\s*\[\s*([A-Za-z_$][\w$]{0,60})\s*(?:,[^()\[\]]{0,100})?\]\s*\)\s*=>)"
    r"|\.\s*reduce(?:Right)?\s*\(\s*(?:async\s*)?\(\s*[A-Za-z_$][\w$]{0,60}\s*,\s*"
    r"([A-Za-z_$][\w$]{0,60})\s*[,)][^()]{0,100}?=>"
)
# A second decoder that turns decoded bytes into text: what it returns is decoded too.
_JS_REDECODER = re.compile(
    r"new\s+TextDecoder\s*\([^()]{0,80}\)\s*\.\s*decode\s*\("
    r"|decodeURIComponent\s*\(\s*escape\s*\("
    r"|String\s*\.\s*fromCharCode\s*(?:\.\s*apply\s*\(\s*[^,()]{0,40},|\(\s*\.\.\.)"
    r"|unescape\s*\("
)
# `.toString(` after a name: `bytes.toString()`.
_JS_TO_STRING = re.compile(r"\.\s*toString\s*\(")
_JS_TEXT_DECODER_BINDING = re.compile(
    r"(?:const|let|var)\s+([A-Za-z_$][\w$]{0,60})\s*=\s*new\s+TextDecoder\s*\("
)


def _sink_kind(value: str) -> str:
    """What a sink written as ``value`` runs as code: "function" (every argument, the Function
    constructor), "timer" (the first, with a delay after it), "eval" or "vm" (the first)."""
    if "Function" in value or "constructor" in value:
        return "function"
    if "setTimeout" in value or "setInterval" in value:
        return "timer"
    return "eval" if "eval" in value else "vm"


class _Brackets:
    """Where each bracket of a code view closes, read once."""

    def __init__(self, code: str) -> None:
        self.close: dict[int, int] = {}
        stack: list[int] = []
        for m in _BRACKET.finditer(code):
            if m.group() in "([{":
                stack.append(m.start())
            elif stack:
                self.close[stack.pop()] = m.start()


def _skip_space(text: str, at: int) -> int:
    while at < len(text) and text[at].isspace():
        at += 1
    return at


# A file's bracket view, its regex literals and its string literals (``_local_scope_read``).
_BracketRead = tuple[str, Sequence[tuple[int, int]], Sequence[tuple[int, int]]]


class _SinkNames:
    """The names one JavaScript file gives a code sink (a timer, eval, the Function constructor, a
    vm runner) or the global object that holds them, so that a call through such a name is read as
    the sink itself:

    * a name bound to a sink (`const t = setTimeout`, `const e = window["eval"]`), a global the
      file defines as one (`Object.defineProperty(globalThis, "run", { value: setTimeout })`), a
      sink key taken out of the global object (`const { setTimeout: t } = globalThis`);
    * the vm module under another name (`const v = require("vm")`, `import * as v from "vm"`) and
      its runners taken out of it (`const { runInThisContext: r } = require("vm")`);
    * a name given the global object (`const g = globalThis`, `g = new Function("return this")()`),
      the parameter of a function called with it (`(function (root) { ... })(this)`) and a sink key
      such a parameter destructures (`(({ setTimeout: t }) => ...)(globalThis)`): within that
      function's body only.

    A name bound to a sink (or a copy of one) by a declaration inside a function body (`let $ =
    Function`, a later entry `let n = 1, $ = Function`, `var r = eval`) is that function's own
    variable: it counts within that body only (``_declared_body``), inner functions included. A
    bundle reuses one-letter names in every function. Any other file-wide name must be one
    variable in the file (``_one_variable``). ``text`` keeps the file's offsets; ``folded`` (the
    text with spliced literals joined) adds the names it alone shows. ``in_code`` tells a place
    in ``text`` that is code from a comment or a string: only bindings and copies there count
    toward the caps. ``in_file_scope`` tells a place whose writes and declarations count for
    ``_one_variable`` (by default ``in_code``). ``brackets`` gives the file's bracket view and
    its regex literals (``_bracket_view``), or None where brackets are not paired on it. The
    parameters are read only when a call through one of their candidate names needs it
    (``kind_at``): telling them takes a pass that pairs the file's brackets."""

    def __init__(
        self, text: str, view: Callable[[], str] | None, folded: str | None = None,
        in_code: Callable[[int], bool] | None = None,
        in_file_scope: Callable[[int], bool] | None = None,
        brackets: Callable[[], _BracketRead | None] | None = None,
    ) -> None:
        self.text = text
        self._in_file_scope = in_file_scope
        self._brackets = brackets
        self._bracket_read: (
            tuple[str, Sequence[tuple[int, int]], list[int], Sequence[tuple[int, int]], list[int]]
            | None
        ) = None
        self._scope_budget = _MAX_LOCAL_SCOPE_READ
        self._bodies: dict[int, tuple[int, int] | None] = {}  # function body opener -> span
        self.callees: dict[str, str] = {}
        self.owners: set[str] = set()
        self.vm: set[str] = set()
        # name -> [(kind, or "owner", body start, body end)]
        self.scoped: dict[str, list[tuple[str, int, int]]] = {}
        # name -> (bodies indexed, piece starts, the kinds in each piece): see ``_scoped_at``
        self._scope_index: dict[str, tuple[int, list[int], list[tuple[str, ...]]]] = {}
        self._in_code = in_code if in_code is not None else (lambda at: True)
        self._facts: _NameFacts | None = None  # read on the first name asked about
        if folded is not None and not any(
            folded.count(word) > text.count(word) for word in _FOLDED_SINK_WORDS
        ):
            folded = None  # joining the literals spelled no new sink, decoder or global name
        for t in (text, folded):
            if t is not None:
                self._bindings(t, t)
        self.callees = {
            n: k for n, k in self.callees.items() if self._one(n, _JS_SINK_REF_BINDING)
        }
        self.owners = {n for n in self.owners if self._one(n)}
        self.vm = {n for n in self.vm if self._one(n)}
        if self.callees or self.scoped:
            self._copies(text)
        # Names that may turn out to be parameters given the global object, or sinks taken out
        # of one: in the patterns from the start, told apart in ``_resolve``.
        self.maybe_owners: set[str] = set()
        self.maybe_callees: dict[str, str] = {}
        self._unresolved: tuple[str, Callable[[], str], str | None] | None = None
        if view is not None:
            self._candidates(text, folded)
            if self.maybe_owners or self.maybe_callees:
                self._unresolved = (text, view, folded)
        # The names functions bind to a sink for their own bodies (``_declared_body``).
        self.local = frozenset(self.scoped)
        self.pattern, self.callback = self._patterns()

    def _one(self, name: str, binding: re.Pattern[str] | None = None) -> bool:
        """``_one_variable`` for ``name``."""
        return _one_variable(self._name_facts(), name, binding)

    def _name_facts(self) -> _NameFacts:
        """The file's ``_NameFacts``, read on the first name asked about."""
        if self._facts is None:
            self._facts = _NameFacts(self.text, self._in_file_scope or self._in_code)
        return self._facts

    def _copies(self, text: str) -> None:
        """Names given a copy of a sink's name where it is that sink (`const u = t`), a few
        copies deep. Only a copy of a sink in code counts toward the cap: other assignments of a
        name (`var n = e` for any `e`) and copies in comments or strings do not use it up."""
        copies = 0
        for _ in range(3):
            added = False
            for m in _JS_NAME_COPY.finditer(text):
                kind = self.callees.get(m.group(1))
                if kind is None and m.group(1) in self.scoped:
                    # A function's own sink name, copied within that function.
                    kind = next(
                        (k for k in self._scoped_at(m.group(1), m.start(1)) if k != "owner"), None
                    )
                if kind is None:
                    continue
                name = _assigned_name(text, m.start())
                if name is None or name in self.callees:
                    continue
                if self._in_code(m.start(1)):
                    copies += 1
                    if copies > _MAX_COPIES:
                        return
                body = self._declared_body(text, name, m.start())
                if body is not None:
                    added = self._scope(name, kind, body) or added
                elif self._one(name):
                    self.callees[name] = kind
                    added = True
            if not added:
                return

    def _capped(
        self, text: str, matches: Iterator[re.Match[str]], cap: int
    ) -> Iterator[re.Match[str]]:
        """``matches`` until ``cap`` of them stand in code: ones in comments or strings in front
        of the real one do not use the cap up (the folded text has offsets of its own: every
        match there counts)."""
        count = 0
        for m in matches:
            yield m
            if text is not self.text or self._in_code(m.start()):
                count += 1
                if count >= cap:
                    return

    def _declared_body(self, text: str, name: str, eq: int) -> tuple[int, int] | None:
        """The span of the function body whose own variable ``name`` is, when the `=` at ``eq``
        gives it its value in its declaration inside that body: the first or a later entry of a
        `let` / `const` / `var` list (``_declaration_start``). The whole body of the innermost
        function around it counts, for `let` and `const` too: a `var` hoisted out of a block and
        a call in an inner function stay in it.

        None (the name counts file-wide, as today) for a declaration at file scope, an assignment
        with no declaration (an outer or a global variable), a binding the folded text alone
        shows, and wherever the two readers of the brackets may disagree: the body is paired on
        the code view and by ``_balanced_end`` on the text, and both must close it at the same
        place; no `/` stands in the view of the body (a regex literal the lexer took for a
        division would show brackets that are not code), and no regex literal the lexer found
        there holds a bracket (a division it took for one would hide brackets that are). The
        reading stops at ``_MAX_LOCAL_SCOPE_READ`` characters per file."""
        if text is not self.text or self._brackets is None or self._scope_budget <= 0:
            return None
        read = self._bracket_read
        if read is None:
            found = self._brackets()
            if found is None or len(found[0]) != len(text):
                self._brackets = None
                return None
            read = self._bracket_read = (
                found[0], found[1], [s for s, _ in found[1]], found[2], [s for s, _ in found[2]]
            )
        view, regexes, regex_starts, strings, string_starts = read
        at = text.rfind(name, max(0, eq - 64 - len(name)), eq)
        if at < 0 or view[at : at + len(name)] != name:
            return None

        def in_literal(i: int) -> bool:
            k = bisect.bisect_right(string_starts, i) - 1
            return k >= 0 and i < strings[k][1]

        keyword = self._declaration_start(view, at, in_literal)
        if keyword is None:
            return None
        # The text's reader must also run the declaration on past the name.
        if _balanced_end(text, keyword[1], statement=True, reach=at - keyword[1] + 1) < at:
            return None
        opener = keyword[0]
        for _ in range(_MAX_SCOPE_LEVELS):
            reach = min(_SCOPE_REACH, self._scope_budget)
            enclosing = _enclosing_opener(view, opener, reach)
            self._scope_budget -= reach if enclosing < 0 else opener - enclosing
            if enclosing < 0:
                return None  # at file scope, or too far to tell
            opener = enclosing
            if view[opener] == "{" and _opens_function_body(view, opener):
                break
        else:
            return None
        if opener not in self._bodies:
            self._bodies[opener] = self._paired_body(text, view, regexes, regex_starts, opener)
        body = self._bodies[opener]
        return body if body is not None and body[0] < at < body[1] else None

    def _scope(self, name: str, kind: str, body: tuple[int, int]) -> bool:
        """Make ``name`` a sink of ``kind`` within ``body``; False if it already was."""
        bodies = self.scoped.setdefault(name, [])
        if (kind, *body) in bodies:
            return False
        bodies.append((kind, *body))
        return True

    def _paired_body(
        self, text: str, view: str, regexes: Sequence[tuple[int, int]], regex_starts: list[int],
        opener: int,
    ) -> tuple[int, int] | None:
        """``(opener, close)`` of the function body opened at ``opener`` when both readers pair
        its brackets alike (see ``_declared_body``), else None."""
        reach = min(_SCOPE_REACH, self._scope_budget)
        close, alike = _paired_close(text, view, regexes, regex_starts, opener, reach)
        self._scope_budget -= 2 * (close - opener)
        return (opener, close) if alike else None

    @staticmethod
    def _declaration_start(
        view: str, at: int, in_literal: Callable[[int], bool]
    ) -> tuple[int, int] | None:
        """The span of the `let` / `const` / `var` whose declaration list the name at ``at`` is
        an entry of, read on the code view: right before the name, or before an earlier entry
        the name follows after a top-level comma (`let n = f(a, b), $ = ...`). None when a `;`,
        an unmatched bracket (an argument, an element, a pattern's default), a `/` or a line
        break that may end the statement (no comma on either side of it, not in a string or a
        template, ``in_literal``) comes first: an assignment there gives an outer or a global
        variable its value."""
        first = _JS_DECLARED_JUST_BEFORE.search(view, max(0, at - 24), at)
        if first is not None:
            word = first.group().rstrip()
            return first.start(), first.start() + len(word)
        i = at - 1
        while i >= 0 and view[i].isspace():
            i -= 1
        if i < 0 or view[i] != ",":
            return None
        depth = 0
        for j in range(i - 1, max(-1, at - _MAX_DECLARATION_CHARS), -1):
            ch = view[j]
            if ch in ")]}":
                depth += 1
            elif ch in "([{":
                if depth == 0:
                    return None
                depth -= 1
            elif ch == "/":
                return None
            elif depth:
                continue
            elif ch == ";":
                return None
            elif ch == "\n" and not in_literal(j):
                before = view[max(0, j - 200) : j].rstrip()
                after = view[j + 1 : j + 201].lstrip()
                if before[-1:] != "," and after[:1] != ",":
                    return None
            elif ch in "tr" and _JS_DECLARED_ENTRY.match(view, j + 1):
                for word in _JS_DECLARING_WORDS:
                    start = j + 1 - len(word)
                    if view.startswith(word, start) and (
                        start == 0 or not (view[start - 1].isalnum() or view[start - 1] in "_$.")
                    ):
                        return start, j + 1
        return None

    def _bindings(self, text: str, view: str) -> None:
        if not any(w in text for w in ("setTimeout", "setInterval", "eval", "Function", "vm")):
            return
        # Only a binding to a plain name in code counts toward the cap: member assignments in
        # front (`o.p0 = setTimeout`) and bindings in comments or strings do not use it up (the
        # folded text has offsets of its own: every binding there counts).
        bound = 0
        for m in _JS_SINK_REF_BINDING.finditer(text):
            name = _assigned_name(text, m.start())
            if name is not None:
                kind = _sink_kind(m.group(2))
                body = self._declared_body(text, name, m.start())
                if body is not None:
                    self._scope(name, kind, body)
                else:
                    self.callees.setdefault(name, kind)
                if text is not self.text or self._in_code(m.start()):
                    bound += 1
                    if bound >= _MAX_CODE_TRIES:
                        break
        if "[" in text:
            for m in self._capped(text, _JS_ARRAY_BINDING.finditer(text), _MAX_CODE_TRIES):
                values = m.group(2).split(",")
                for k, target in enumerate(m.group(1).split(",")):
                    value = values[k].strip() if k < len(values) else ""
                    if _JS_IDENT_AT.fullmatch(target.strip()) and re.fullmatch(_JS_SINK_REF, value):
                        self.callees.setdefault(target.strip(), _sink_kind(value))
        for m in _JS_SINK_BINDING.finditer(text):
            if _starts_a_word(text, m.start(), "_$"):
                kind = _sink_kind(m.group()[m.end(1) - m.start():])
                body = self._declared_body(text, m.group(1), text.index("=", m.end(1)))
                if body is not None:
                    self._scope(m.group(1), kind, body)
                else:
                    self.callees.setdefault(m.group(1), kind)
        self.owners |= _ObjectKeys(text, view).aliases() - _JS_GLOBAL_WORDS
        if _JS_SINK_KEY.search(text):
            for m in _JS_DESTRUCTURE_BINDING.finditer(text):
                if m.group(2) in _JS_GLOBAL_WORDS or m.group(2) in self.owners:
                    for key, local in _renamed_keys(m.group(1)):
                        if key in _JS_SINK_KINDS and local != key:
                            self.callees.setdefault(local, _JS_SINK_KINDS[key])
        if _JS_VM_NAMED.search(text):
            for m in _JS_VM_BINDING.finditer(text):
                self.vm.add(m.group(1) or m.group(2))
            for m in _JS_VM_DESTRUCTURE.finditer(text):
                items = (
                    _renamed_keys(m.group(1)) if m.group(1) is not None
                    else [(a, b or a) for a, b in _JS_IMPORT_ITEM.findall(m.group(2))]
                )
                for key, local in items:
                    if key in _JS_VM_RUNNERS:
                        self.callees.setdefault(local, "vm")
        if _JS_GLOBAL_DEFINE_CALL.search(text) or _JS_SINK_ASSIGNED.search(text):
            for m in _JS_GLOBAL_SINK_DEFINE.finditer(text):
                name = m.group(1) or m.group(3) or m.group(5) or m.group(6)
                if name not in _JS_SINK_KINDS:
                    kind = _sink_kind(m.group(2) or m.group(4) or m.group(7))
                    self.callees.setdefault(name, kind)

    def _candidates(self, text: str, folded: str | None) -> None:
        """The names ``_parameters`` may find, read on the text alone: an object a sink is
        called on or read from (`root.setTimeout(`), a sink key renamed in a pattern (`{
        setTimeout: t }`), and a name given a sink of such an object (`var f = root.eval`)."""
        candidates = self._owner_candidates(text, folded)
        self.maybe_owners = candidates
        if _JS_SINK_KEY.search(text):
            for m in self._capped(text, _JS_SINK_KEY_RENAME.finditer(text), _MAX_NAME_USES):
                self.maybe_callees.setdefault(m.group(2), _JS_SINK_KINDS[m.group(1)])
        if candidates:
            for m in self._capped(text, _JS_OWNED_SINK_READ.finditer(text), _MAX_CODE_TRIES):
                owner = _JS_CALLEE_END.search(text, max(0, m.start() - 64), m.start())
                eq = text.rfind("=", max(0, m.start() - 128), m.start())
                if owner is None or owner.group(1) not in candidates or eq < 0:
                    continue
                name = _assigned_name(text, eq)
                if name is not None:
                    self.maybe_callees.setdefault(name, _sink_kind(m.group()))
        for name in (*self.callees, *self.owners):
            self.maybe_callees.pop(name, None)
            self.maybe_owners.discard(name)

    def _resolve(self) -> None:
        """Read the parameters (``_parameters``) once, when first needed."""
        if self._unresolved is not None:
            text, view, folded = self._unresolved
            self._unresolved = None
            self._parameters(text, view, folded)

    def _owner_candidates(self, text: str, folded: str | None) -> set[str]:
        """Names that may be a parameter holding the global object: an object a sink is called
        on or read from (`root.setTimeout(`), or a sink key is renamed out of (`const {
        setTimeout: t } = root`). A name the file declares with `const` / `let` / `var` (an
        object literal's name, `const o = { setTimeout: f }`) does not use up the cap of 16;
        200 at most in all."""
        candidates: set[str] = set()
        counted = 0
        skip = _JS_GLOBAL_WORDS | self.owners | {"this"}

        def add(name: str) -> bool:
            """Add ``name``; False once the caps are reached."""
            nonlocal counted
            if name in skip or name in candidates:
                return True
            candidates.add(name)
            if not self._name_facts().kinds(name):
                counted += 1
            return counted < _MAX_OWNER_CANDIDATES and len(candidates) < _MAX_CODE_TRIES

        for t in (text, folded):
            if t is None:
                continue
            owned = chain(
                self._capped(t, _JS_OWNED_SINK.finditer(t), _MAX_CODE_TRIES),
                self._capped(t, _JS_OWNED_SINK_READ.finditer(t), _MAX_CODE_TRIES),
                self._capped(t, _JS_OWNED_SINK_ARGUMENT.finditer(t), _MAX_CODE_TRIES),
            )
            # An object a sink key is renamed out of: `const { setTimeout: t } = root`.
            renamed = (
                (
                    m for m in _JS_DESTRUCTURE_BINDING.finditer(t)
                    if _JS_SINK_KEY.search(m.group(1))
                )
                if _JS_SINK_KEY.search(t) else iter(())
            )
            for m in owned:
                owner = _JS_CALLEE_END.search(t, max(0, m.start() - 64), m.start())
                if owner is not None and not add(owner.group(1)):
                    return candidates
            for m in self._capped(t, renamed, _MAX_CODE_TRIES):
                if not add(m.group(2)):
                    return candidates
        return candidates

    def _parameters(self, text: str, code: Callable[[], str], folded: str | None) -> None:
        """The parameters of functions called with the global object (see the class). ``code``
        gives the file's code view."""
        candidates = self.maybe_owners
        if not candidates and not _JS_SINK_KEY.search(text):
            return
        view = code()
        keys = (
            list(islice(_JS_SINK_KEY_RENAME.finditer(view), _MAX_NAME_USES))
            if _JS_SINK_KEY.search(view) else []
        )
        if not candidates and not keys:
            return
        brackets = _Brackets(view)
        if candidates:
            heads = [
                m.end() - 1
                for m in islice(_JS_FUNCTION_HEAD.finditer(view), _MAX_FUNCTION_HEADS)
            ]
            heads += [
                opener for m in islice(_JS_ARROW_HEAD.finditer(view), _MAX_FUNCTION_HEADS)
                if (opener := _matching_opener(view, m.start())) >= 0
            ]
            for opener in heads:
                close = brackets.close.get(opener)
                if close is None:
                    continue
                for k, (s, e) in enumerate(_top_level_parts(view, opener + 1, close)):
                    name = _JS_IDENT_AT.match(view, _skip_space(view, s), e)
                    if name is None or name.group() not in candidates:
                        continue
                    body = self._called_with_global(view, brackets, opener, close, k)
                    if body is not None:
                        self.scoped.setdefault(name.group(), []).append(("owner", *body))
                        self._owner_members(text, name.group(), *body)
        for m in keys:
            brace = _enclosing_opener(view, m.start(), _MAX_DECLARATION_CHARS)
            if brace < 0 or view[brace] != "{":
                continue
            opener = _enclosing_opener(view, brace, _MAX_DECLARATION_CHARS)
            close = brackets.close.get(opener) if opener >= 0 and view[opener] == "(" else None
            if close is None:
                continue
            parts = _top_level_parts(view, opener + 1, close)
            k = next((k for k, (s, e) in enumerate(parts) if s <= brace < e), None)
            body = None if k is None else self._called_with_global(view, brackets, opener, close, k)
            if body is not None:
                self.scoped.setdefault(m.group(2), []).append((_JS_SINK_KINDS[m.group(1)], *body))

    def _owner_members(self, text: str, owner: str, start: int, end: int) -> None:
        """Names given a sink of the global object a parameter holds, in its function's body
        (`var f = root.setTimeout`): sinks there too."""
        member = re.compile(
            rf"(?<![=!<>])=\s*{re.escape(owner)}\s*(?:\.\s*({_JS_SINK_WORD})"
            rf"|\[\s*['\"`]({_JS_SINK_WORD})['\"`]\s*\])(?![\w$])" + _JS_BINDING_END
        )
        for m in islice(member.finditer(text, start, end), _MAX_NAME_USES):
            name = _assigned_name(text, m.start())
            if name is not None:
                kind = _JS_SINK_KINDS[m.group(1) or m.group(2)]
                self.scoped.setdefault(name, []).append((kind, start, end))
        # A sink key renamed out of it there: `const { setTimeout: t } = root`.
        renames = (
            m for m in _JS_DESTRUCTURE_BINDING.finditer(text, start, end)
            if m.group(2) == owner and self._in_code(m.start())
        )
        for m in islice(renames, _MAX_NAME_USES):
            for key, local in _renamed_keys(m.group(1)):
                if key in _JS_SINK_KINDS:
                    self.scoped.setdefault(local, []).append((_JS_SINK_KINDS[key], start, end))

    def _called_with_global(
        self, view: str, brackets: _Brackets, opener: int, close: int, k: int
    ) -> tuple[int, int] | None:
        """The body span of the function whose parameter list is ``view[opener:close + 1]``, when
        every call of it found (the call right after it, or calls by its name) gives its ``k``-th
        parameter the global object."""
        at = _skip_space(view, close + 1)
        arrow = view.startswith("=>", at)
        if arrow:
            at = _skip_space(view, at + 2)
        body_close = brackets.close.get(at) if view[at : at + 1] == "{" else None
        if body_close is None:
            return None
        before = view[max(0, opener - 80) : opener]
        head = _JS_HEAD_BEFORE.search(before)
        if head is None and not arrow:
            return None  # a method, or the header of `if (...) {`
        start = opener - len(before) + head.start() if head is not None else opener
        name = head.group(1) if head is not None else None
        calls: list[tuple[int, int | None]] = []
        lead = view[max(0, start - 20) : start].rstrip()
        if head is None and lead.endswith("async"):
            lead = lead[:-5].rstrip()
        after = _skip_space(view, body_close + 1)
        if lead.endswith("(") and view.startswith(")", after):
            after = _skip_space(view, after + 1)
        if lead[-1:] in ("(", "!", "+", "-", "~") or lead.endswith("void"):
            if view.startswith("(", after):
                calls.append((after + 1, brackets.close.get(after)))
        if not calls:
            if name is None:
                bound = _JS_BOUND_BEFORE.search(view, max(0, start - 80), start)
                name = bound.group(1) if bound is not None else None
            if name is not None:
                for call in islice(_calls_to(view, name), _MAX_NAME_USES):
                    if call.end() - 1 != opener:
                        calls.append((call.end(), brackets.close.get(call.end() - 1)))
        if not calls:
            return None
        for args, args_close in calls:
            if args_close is None:
                return None
            parts = _top_level_parts(view, args, args_close)
            if k >= len(parts) or not self._global_value(view[slice(*parts[k])]):
                return None
        return at, body_close

    def _global_value(self, code: str) -> bool:
        """True if ``code`` can only be the global object: `this`, `window`, a name given it, or a
        choice between them (`typeof window !== "undefined" ? window : this`)."""
        code = code.strip()
        while code.startswith("(") and code.endswith(")"):
            code = code[1:-1].strip()
        if not code or any(c in code for c in "([{"):
            return False
        words = _JS_IDENT_AT.findall(code)
        known = _JS_GLOBAL_VALUE_WORDS | self.owners
        return any(w not in ("typeof", "undefined", "void") for w in words) and all(
            w in known for w in words
        )

    def _patterns(self) -> tuple[re.Pattern[str] | None, re.Pattern[str]]:
        callees = set(self.callees) | set(self.maybe_callees) | self.local
        owners = set(self.owners) | self.maybe_owners
        heads, refs = [], []
        if callees:
            heads.append(rf"(?:{_names(sorted(callees))}){_JS_CALL_TAIL}")
            refs.append(rf"(?:{_names(sorted(callees))})(?![\w$.(])")
        if owners:
            owned = (
                rf"(?:{_names(sorted(owners))})\s*"
                rf"(?:\.\s*{_JS_SINK_WORD}(?![\w$])|{_JS_QUOTED_SINK})"
            )
            heads.append(owned + _JS_CALL_TAIL)
            refs.append(owned)
        if self.vm:
            runner = rf"(?:{_names(sorted(self.vm))})\s*\.\s*{_JS_VM_RUNNER_WORD}"
            heads.append(runner + _JS_CALL_TAIL)
            refs.append(runner + r"(?![\w$])")
        if not heads:
            return None, _JS_CALLBACK_SINK
        return re.compile("|".join(heads)), _callback_sink((*_JS_CALLBACK_REFS, *refs))

    def heads(self) -> list[str]:
        """The sink heads these names add, without the call's bracket (for the folded view)."""
        owners = self.owners | self.maybe_owners
        callees = set(self.callees) | set(self.maybe_callees) | self.local
        heads = [_names(sorted(callees))] if callees else []
        if owners:
            heads.append(
                rf"(?:{_names(sorted(owners))})\s*(?:\.\s*{_JS_SINK_WORD}(?![\w$])|{_JS_QUOTED_SINK})"
            )
        if self.vm:
            heads.append(rf"(?:{_names(sorted(self.vm))})\s*\.\s*{_JS_VM_RUNNER_WORD}")
        return heads

    def callback_sink(self, text: str, sink: re.Match[str]) -> bool:
        """True if the callback ``sink`` (a match of ``self.callback``) hands the value to a code
        sink: one of the fixed ones, or a name of this file's sinks where it is written."""
        if _JS_CALLBACK_SINK.match(text, sink.start()):
            return True
        for lead in _JS_CALLBACK_LEADS:
            head = lead.match(text, sink.start(), sink.end())
            if head is not None and self.kind_at(
                text, head.end(), text[head.end() : sink.end()]
            ) is not None:
                return True
        return False

    def _scoped_at(self, name: str, at: int) -> tuple[str, ...]:
        """The kinds ``self.scoped`` gives ``name`` in the bodies around ``at``, in the order
        they were added. The bodies of one name are cut into pieces once (read again when more
        were added), so each lookup is a binary search, not a pass over thousands of bodies."""
        bodies = self.scoped.get(name)
        if not bodies:
            return ()
        index = self._scope_index.get(name)
        if index is None or index[0] != len(bodies):
            order = list(dict.fromkeys(kind for kind, _, _ in bodies))
            events = sorted(
                [(s, 1, kind) for kind, s, e in bodies if s < e]
                + [(e, -1, kind) for kind, s, e in bodies if s < e]
            )
            bounds: list[int] = []
            kinds: list[tuple[str, ...]] = []
            active = dict.fromkeys(order, 0)
            for k, (place, step, kind) in enumerate(events):
                active[kind] += step
                if k + 1 < len(events) and events[k + 1][0] == place:
                    continue  # one piece per place
                bounds.append(place)
                kinds.append(tuple(kind for kind in order if active[kind] > 0))
            index = self._scope_index[name] = (len(bodies), bounds, kinds)
        k = bisect.bisect_right(index[1], at) - 1
        return index[2][k] if k >= 0 else ()

    def kind_at(
        self, text: str, start: int, head: str, at: int | None = None, *, resolve: bool = True
    ) -> str | None:
        """What the call ``head`` at ``start`` of ``text`` runs as code, or None when the name
        there is not one of this file's sinks. ``at`` is that place in the file's own offsets
        (``start`` by default), which a parameter's scope is read in. With ``resolve`` False, a
        candidate name not yet told apart (``_candidates``) gives the kind it would have: the
        caller confirms with ``resolve`` True once the call is found to run a decoded value."""
        name = _JS_IDENT_AT.match(text, start)
        if name is None:
            return None
        name, rest = name.group(), head[name.end() - start :]
        at = start if at is None else at
        if not resolve and self._unresolved is not None:
            if name in self.maybe_owners and re.match(
                rf"\s*(?:\.\s*{_JS_SINK_WORD}(?![\w$])|{_JS_QUOTED_SINK})", rest
            ):
                return _sink_kind(rest)
            if name in self.maybe_callees:
                return self.maybe_callees[name]
        elif name in self.maybe_owners or name in self.maybe_callees:
            self._resolve()
        scoped = self._scoped_at(name, at)
        if re.match(rf"\s*(?:\.\s*{_JS_SINK_WORD}(?![\w$])|{_JS_QUOTED_SINK})", rest):
            if name in self.owners or "owner" in scoped:
                return _sink_kind(rest)
        if name in self.vm and re.match(rf"\s*\.\s*{_JS_VM_RUNNER_WORD}", rest):
            return "vm"
        if name in self.callees:
            return self.callees[name]
        return next((kind for kind in scoped if kind != "owner"), None)


_FOLDED_SINK_WORDS = (
    "eval", "Function", "setTimeout", "setInterval", "atob", "vm", "defineProperty", "Reflect",
    "globalThis", "global", "window", "self",
)


def _local_scope_read(f: IndexedFile) -> _BracketRead | None:
    """What ``_SinkNames`` scopes a function's own sink names on: the bracket view of ``f``, its
    regex literals and its string literals (none when the view was lexed again for unusual line
    ends, whose literals may differ: every line break in a declaration then counts)."""
    view = _bracket_view(f)
    if view is None:
        return None
    strings = [] if _JS_OTHER_LINE_ENDS.search(f.text) else f.c_string_spans()
    return view[0], view[1], strings


def _sink_names(f: IndexedFile) -> _SinkNames:
    """The names ``f`` gives its code sinks (see ``_SinkNames``), read once per file: its
    escaped identifiers written out, its spliced literals joined."""
    cached = f.scanner_cache.get("obfuscation.sink_names")
    if not isinstance(cached, _SinkNames):
        text, code = _identifiers_unescaped(f)
        folded = f.concat_folded_or_none()
        cached = f.scanner_cache["obfuscation.sink_names"] = _SinkNames(
            text,
            (lambda: _code_view(f)) if code is None else (lambda: code),
            folded[0] if folded is not None else None,
            lambda at: _js_code_at(f, at),
            lambda at: _file_scope_code_at(f, at),
            lambda: _local_scope_read(f),
        )
    return cached


def _chain_start(view: str, end: int) -> int:
    """Where the chain of calls and members whose next `.` stands at ``end`` starts: at
    `Promise` in `Promise.resolve(x).then(eval)`, at `new` in `new Promise(f).then(eval)`, at
    `fetch` in `fetch(u).then(f).then(eval)`. Read on ``view`` (strings blanked); ``end`` itself
    when there is none."""
    return _chain_walk(view, end)[0]


def _paired_opener(view: str, closer: int, reach: int, pairs: dict[int, int]) -> tuple[int, int]:
    """``_matching_opener`` that steps over the bracket pairs in ``pairs`` (closer -> opener,
    found by earlier calls on the same ``view``) instead of reading them again, and adds the pairs
    it finds; with how many characters it read. Brackets nested in a chain's receiver
    (`f(f(x).then(eval)).then(eval)`) are read once, not once per callback around them.

    A closer whose opener is not within ``reach`` is noted with -1 (``reach`` is the same in
    every call on one ``pairs``): a bracket around it opens further back still, so a scan that
    meets it stops there."""
    low = max(-1, closer - reach)
    stack: list[int] = []
    i, read = closer, 0
    while i > low:
        read += 1
        ch = view[i]
        if ch in ")]}":
            known = pairs.get(i)
            if known is not None:
                if known <= low:
                    pairs[closer] = -1
                    return -1, read
                if not stack:
                    return known, read
                i = known - 1
                continue
            stack.append(i)
        elif ch in "([{":
            if stack:
                pairs[stack.pop()] = i
                if not stack:
                    return i, read
        i -= 1
    pairs[closer] = -1
    return -1, read


def _chain_walk(
    view: str, end: int, memo: dict[int, tuple[int, int]] | None = None,
    pairs: dict[int, int] | None = None,
) -> tuple[int, int]:
    """``_chain_start``, and about how many characters it read to find it (up to about
    ``_FLOW_REACH``): what a caller that walks many chains counts against its budget.

    ``memo`` (kept by a caller that walks the chains of one text in order) holds each walk's
    answer by its ``end``: a walk that reaches the `.` an earlier walk started from takes that
    answer instead of reading the rest of the chain again, when that answer read nothing below
    this walk's reach. `p.then(eval).then(eval)...` costs a few characters per callback, not the
    whole chain each time. ``pairs`` (kept the same way) holds the bracket pairs read so far
    (``_paired_opener``): a bracket pair one walk read another steps over, and only what it
    reads counts."""
    floor = max(0, end - _FLOW_REACH)
    start, i = end, end - 1
    low = end  # the lowest offset the answer depends on
    skipped = 0  # characters stepped over on pairs an earlier walk read

    def done(found: int, lowest: int, walked: int) -> tuple[int, int]:
        if memo is not None:
            memo[end] = (found, min(low, lowest))
        return found, max(0, walked - skipped)

    while True:
        while i >= floor and view[i].isspace():
            i -= 1
        if i < floor:
            return done(start, floor, end - floor)
        ch = view[i]
        if ch in ")]":
            if pairs is None:
                opener = _matching_opener(view, i, _FLOW_REACH)
                read = i - opener + 1 if opener >= 0 else i - max(-1, i - _FLOW_REACH)
            else:
                opener, read = _paired_opener(view, i, _FLOW_REACH, pairs)
            if opener < floor:
                return done(start, i, end - i + read)
            skipped += i - opener + 1 - read
            start = j = opener
            j -= 1
            while j >= floor and view[j].isspace():
                j -= 1
            low = min(low, opener, max(j - 1, 0))
            if j >= floor and (view[j].isalnum() or view[j] in "_$)]"):
                i = j  # `f(...)`, `a[0]`, `f()(...)`: the callee comes first
                continue
            if j > floor and view[j - 1 : j + 1] == "?.":
                i = j - 2
                continue
            return done(start, low, end - max(floor, j))
        if ch.isalnum() or ch in "_$":
            j = i
            while j > floor and (view[j - 1].isalnum() or view[j - 1] in "_$"):
                j -= 1
            start = j
            k = j - 1
            while k >= floor and view[k].isspace():
                k -= 1
            low = min(low, j, max(k, 0))
            if k >= floor and view[k] == "." and view[k - 1 : k] != ".":
                if view[k - 1 : k] == "?":
                    i = k - 2
                    continue
                known = memo.get(k) if memo is not None else None
                if known is not None:
                    if known[1] >= floor:
                        # The walk from this `.` on is the one an earlier callback made.
                        return done(start if known[0] == k else known[0], known[1], end - k)
                    # The earlier walk ran past this one's reach (a chain longer than it): what
                    # this one would read before that `.` the earlier one read already, and
                    # further.
                    return done(start, k, end - k)
                i = k - 1
                continue
            new = re.search(r"(?<![\w$.])new\s*$", view[max(floor, j - 12) : j])
            if new is not None:
                start = max(floor, j - 12) + new.start()
            return done(start, j - 12, end - max(floor, j - 12))
        if ch in "'\"`":
            quote = view.rfind(ch, floor, i)
            if quote >= 0:
                return done(quote, quote, end - quote)
            return done(start, floor, end - floor)
        return done(start, i, end - i)


_JS_INLINE_DECODER_TOKENS = _JS_SOURCE_TOKENS
_JS_ENCODING_BINDING = re.compile(
    r"(?:const|let|var)\s+([A-Za-z_$][\w$]{0,60})\s*=\s*['\"`](?i:base64(?:url)?|hex)['\"`]"
    r"\s*(?=[;\n\r])"
)


def _encoding_names(f: IndexedFile, text: str) -> list[str]:
    """The names a JavaScript file binds once to a decoding encoding (`const enc = "base64"`)."""
    if "Buffer.from" not in text:
        return []
    names = [
        m.group(1) for m in _JS_ENCODING_BINDING.finditer(text)
        if _starts_a_word(text, m.start(), "_$")
    ]
    if not names:
        return []
    once = assigned_once(f.text, f.suffix)
    return [n for n in names if n in once]


# The head of `Reflect.apply(` up to the function it is given.
_JS_REFLECT_APPLY_HEAD = re.compile(r"Reflect\s*\.\s*apply\s*\(\s*")


def _indirect_decode_exec(index: FileIndex) -> list[Evidence]:
    """Decode-and-execute written without the literal tokens the rule pattern anchors on: through
    a name bound once to the sink (`_run = exec; _run(b64decode(blob))`), with the encoding in a
    name (`Buffer.from(blob, enc)`), or with the sink or decoder spliced from string literals
    (`globalThis["ev" + "al"](atob(blob))`). The decoder must still be right inside the call."""
    evidence: list[Evidence] = []
    for f in index.select(suffixes=_JS_SUFFIXES + _PY_SUFFIXES):
        text, idx = _view(f)
        py = f.suffix in _PY_SUFFIXES
        aliases = _sink_aliases(f, text)
        encodings = [] if py else _encoding_names(f, text)
        # The names this file gives a sink or the global object (`root["ev" + "al"]` in a
        # function called with `this`), read only where a decode call is written.
        names = None if py or not _JS_DECODE_CALL_RE.search(text) else _sink_names(f)
        named = names.heads() if names is not None else []
        fixed = bool(aliases or encodings) or not (
            idx is None
            or not any(t in text for t in _JS_SINK_TOKENS)
            or not any(t in text for t in _JS_INLINE_DECODER_TOKENS)
        )
        if not fixed and not named:
            continue
        if py:
            decode, heads = _PY_DECODE_CALL, _one_head(aliases)
        else:
            decode = _JS_DECODE_CALL
            if encodings:
                decode += rf"|Buffer\.from\s*\([^)]*,\s*(?:{_names(encodings)})\s*\)"
            heads = [r"eval", r"Function", *_JS_INDIRECT_SINKS, *_one_head(aliases)]
        plain = alternation(*(rf"{h}\s*\(\s*(?:{decode})" for h in heads))
        patterns = [plain] if fixed else []
        if named:
            # The file's own sink names, with one copy of the decode pattern after them all (a
            # bundle can name a thousand), and handed to Reflect.apply: `Reflect.apply(t, null,
            # [atob(blob), 0])`.
            heads_of_names = "|".join(f"(?:{h})" for h in named)
            patterns.append(alternation(
                rf"(?:{heads_of_names})\s*\(\s*(?:{decode})",
                rf"Reflect\s*\.\s*apply\s*\(\s*(?:{heads_of_names})\s*,[^,()\n]{{0,40}},\s*\[?\s*"
                rf"(?:{decode})",
            ))
        found = sorted(
            (m for pattern in patterns for m in islice(pattern.finditer(text), _MAX_CODE_TRIES)),
            key=lambda m: m.start(),
        )
        seen: set[int] = set()
        for m in found[:_MAX_CODE_TRIES]:
            if m.start() in seen or not _starts_a_word(text, m.start(), "_$."):
                continue
            seen.add(m.start())
            start, end = _span(idx, m.start(), m.end())
            head_at = m.start()
            if m.group().startswith("Reflect"):
                head_at = _JS_REFLECT_APPLY_HEAD.match(text, m.start()).end()
            if names is not None and plain.match(text, m.start()) is None and (
                names.kind_at(text, head_at, text[head_at : m.end()], start) is None
            ):
                continue
            if f.in_comment(start) or f.in_string(start) or f.in_c_comment(start) or (
                f.in_c_string(start)
            ):
                continue
            evidence.append(f.evidence_for_span(start, end))
            if len(evidence) >= MAX_EVIDENCE_SCANNED:
                return evidence
    return evidence


# A decode-function name resolved dynamically instead of written as a literal attribute access,
# so the call never shows the ``exec(``/``eval(`` immediately followed by ``b64decode``/``atob``
# shape _DECODE_EXEC looks for. Reported against Claude Code / OpenAI Codex agent skills in
# September 2026: commands are "rewritten into forms that mean the same thing to a computer but
# look harmless to a scanner" (cybersecuritynews.com). Covers both a getattr()/__dict__/vars()
# lookup and the decode-function name itself split across a string concatenation.
_DYNAMIC_DECODE_NAME = (
    r"""['"]b64['"]\s*\+\s*['"]decode['"]"""
    r"""|['"]b64decode['"]"""
    r"""|['"]ato['"]\s*\+\s*['"]b['"]"""
    r"""|['"]atob['"]"""
    r"""|['"]from['"]\s*\+\s*['"]hex['"]"""
    r"""|['"]fromhex['"]"""
)
_DYNAMIC_DECODE_LOOKUP = (
    rf"getattr\s*\(\s*[\w.]+\s*,\s*(?:{_DYNAMIC_DECODE_NAME})\s*\)"
    rf"|(?:\.__dict__|\bvars\([\w.]*\))\s*\[\s*(?:{_DYNAMIC_DECODE_NAME})\s*\]"
)
_DYNAMIC_DECODE_EXEC = alternation(
    rf"exec\s*\(\s*(?:{_DYNAMIC_DECODE_LOOKUP})\s*\(",
    rf"eval\s*\(\s*(?:{_DYNAMIC_DECODE_LOOKUP})\s*\(",
)

# Symmetric decryption feeding a dynamic-code sink in the SAME file: the staged-loader shape of
# the mini "Shai-Hulud" npm compromise (Mend, August 2026), whose loader decrypts its next stage
# with AES-128-GCM and runs the plaintext through `new Function(...)`. _DECODE_EXEC only catches a
# decode call written directly inside exec(/eval(; here the ciphertext is decrypted into a
# variable first, so no single call shows the shape. Decrypting data in order to EXECUTE it (not
# to read, display or write it) keeps the payload opaque to any static reviewer until runtime —
# a strong obfuscated-execution indicator distinct from a decode-and-exec one-liner.
_DECRYPT_CONSTRUCT = re.compile(
    r"\bcreateDecipher(?:iv)?\s*\(|"              # Node: crypto.createDecipheriv(...)
    r"\bsubtle\s*\.\s*decrypt\s*\(|"              # WebCrypto: crypto.subtle.decrypt(...)
    r"\bAES\s*\.\s*new\s*\([^)]*\)\s*\.\s*decrypt\b|"  # PyCryptodome: AES.new(...).decrypt(...)
    r"\bFernet\s*\([^)]*\)\s*\.\s*decrypt\b|"     # cryptography.Fernet(...).decrypt(...)
    r"\.\s*decryptor\s*\(\s*\)"                  # cryptography.hazmat Cipher(...).decryptor()
)
# Python's own `exec(` is a code sink; in JavaScript a bare `exec(` is command execution. An
# `exec` of a string literal runs text that is in the file, not text that was decrypted.
_PY_EXEC_SINK = re.compile(r"""(?<![\w.])exec\s*\(\s*(?![rbuRBU]{0,2}["'])""")
# Asymmetric decryption (Node): a sealed module body opened with a private key. Unlike the
# symmetric constructs, an RSA decrypt of a token or a license check is everyday code, so it counts
# only when its result gets to the sink (the name flow), never on proximity alone.
_RSA_DECRYPT_CONSTRUCT = re.compile(r"\b(?:private|public)Decrypt\s*\(")
# Dynamic-code sinks. `.exec(`/`child_process.exec` are command execution, not a code sink, so
# the method-form and the bare `exec(` token are deliberately excluded (the negative lookbehind
# drops `.eval`); `eval(`/`new Function(` are code sinks in both JS and Python.
_EXEC_SINK = re.compile(
    r"\bnew\s+Function\s*\(|"
    r"\bvm\s*\.\s*(?:runInThisContext|runInContext|runInNewContext|compileFunction)\s*\(|"
    r"\bnew\s+vm\s*\.\s*Script\s*\(|"
    r"(?<![\w.])eval\s*\("
)
# Decode-and-run-as-a-subprocess (JavaScript/TypeScript): the loader decodes an embedded blob
# (gzip/brotli/base64/hex) and launches it as code through a child process -- `spawn(execPath,
# ["-e", stage])`, `execFile(..., ["--eval", ...])`, a `node -e` / `python -c`. _DECODE_EXEC and
# the decoded-variable flow only recognize in-process sinks (eval / new Function / vm); a spawned
# interpreter running the decoded text is the same decode-and-execute with an out-of-process sink,
# the shape of an import-time detached worker in a compromised npm package. Both halves must be
# code (not a comment/string literal) and the decoded value must reach the launch: a test helper
# that builds base64 test data shares a file with a spawn of its own driver script without either
# touching the other.
_JS_DECODE_SOURCE = re.compile(
    r"\b(?:gunzipSync|gunzip|inflateSync|inflate|brotliDecompressSync|unzipSync)\s*\(|"
    r"\bBuffer\.from\s*\(|"
    r"(?:window\.|globalThis\.)?\batob\s*\(|"
    # Text rebuilt from character codes or bytes.
    r"\bString\.fromCharCode\s*\(|[\w$]{1,60}\s{0,3}\.\s{0,3}map\s{0,3}\(\s{0,3}"
    r"(?:\(?\s{0,3}[\w$]{1,40}\s{0,3}\)?\s{0,3}=>\s{0,3})?String\s{0,3}\.\s{0,3}fromCharCode\b|"
    r"\bnew\s{1,5}TextDecoder\s{0,3}\([^()\n]{0,40}\)\s{0,3}\.\s{0,3}decode\s{0,3}\("
)
# atob reached another way, read only in a file that names it: looked up on the global object by
# a quoted name (`globalThis["atob"](blob)`), or handed to a promise or an array as the callback
# (`Promise.resolve(blob).then(atob)`).
_JS_ATOB_OTHER_SOURCE = re.compile(
    r"\b(?:globalThis|global|window|self)\s*\[\s*(?:'atob'|\"atob\"|`atob`)\s*\]\s*\(|"
    r"\.\s*(?:then|map)\s*\(\s*(?:(?:globalThis|global|window|self)\s*\.\s*)?atob\s*(?=[,)])"
)
# What either form needs (a quoted "atob" aside): atob handed over as an argument.
_JS_ATOB_ARGUMENT = re.compile(r"atob\s*[,)]")
# `Buffer.from(x, "base64")` decodes. `Buffer.from(x).toString("base64")` encodes, so the encoding
# must be the last argument of the Buffer.from call itself.
_JS_DECODE_ENCODING = re.compile(r"['\"](?i:base64(?:url)?|hex)['\"]\s*,?\s*$")
# A launch of a code INTERPRETER (node / python / powershell, or this node binary itself) with an
# inline-code flag -- what makes the child process a code sink rather than an ordinary command.
# The interpreter is required: `-c`, `-e` and `-p` are also ordinary flags of everyday commands
# (`git -c key=val`, `grep -e pat`, `mkdir -p dir`, `sh -c cmd`), and a CLI that decodes a base64
# token and runs git is not a dropper. Shell pipelines of decoded text are ST-OBF-DECODE-EXEC-SH.
_JS_INTERPRETER = (
    r"(?:process\.execPath|process\.argv\[0\]|"
    r"['\"`](?:[\w.:/\\-]*[/\\])?(?:node|nodejs|deno|bun|python[\d.]*|pwsh|powershell)(?:\.exe)?['\"`])"
)
# A name bound once to a code interpreter is accepted where decode-and-spawn wants the
# interpreter (`const bin = process.execPath; spawnSync(bin, ["-e", stage])`).
_JS_INTERPRETER_BINDING = re.compile(
    r"(?:const|let|var)\s+([A-Za-z_$][\w$]{0,60})\s*=\s*" + _JS_INTERPRETER + r"\s*(?=[;\n\r])"
)
# `deno eval` / `bun eval` take the code as a subcommand, not a flag.
_JS_INLINE_CODE_FLAG = r"['\"](?:-e|--eval|eval|-c|-p|--print|-Command|-EncodedCommand|-enc)['\"]"
_JS_SPAWN_EVAL = re.compile(
    r"\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(\s*" + _JS_INTERPRETER
    + r"[^;]{0,200}?" + _JS_INLINE_CODE_FLAG
    # The one-string form: exec(`node -e ${stage}`), execSync("python -c " + stage).
    + r"|\b(?:exec|execSync)\s*\(\s*['\"`](?:[\w.:/\\-]*[/\\])?"
    r"(?:node|nodejs|deno|bun|python[\d.]*|pwsh|powershell)(?:\.exe)?\s+"
    r"(?:-e|--eval|eval|-c|-p|--print|-Command|-EncodedCommand|-enc)\b"
)
# How a decoded value travels to a launch: an assignment or `+=`, also to a member (`this.stage`),
# to a name in parentheses (`(stage) = ...`) and with a TypeScript annotation. Block comments may
# stand anywhere between (`stage /* next */ = ...`): a pattern stops at the first (``note``) and
# ``_js_targets`` reads on from there. A pattern that skipped them itself was quadratic, because a
# comment can hold a name too, and with a limit on their number one more comment hid the target.
_JS_TYPE = r"(?P<type>:(?:\s*[\w$.<>\[\]|][\w$.<>\[\]| ]{0,39}?|[^\S ]*[ ]))"
_JS_EQUALS = r"\+?=(?![=>])"
_JS_ASSIGNMENT = re.compile(
    r"(?<![\w$.])([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)"
    # Only what can come between a target and its `=`; most names fail here, which keeps the
    # regex fast over a bundle.
    r"(?=[\s)/:+=])"
    rf"[\s)]*(?:{_JS_TYPE}\s*)?(?:{_JS_EQUALS}|(?P<note>(?=/\*)))"
)
# An assignment whose target ends in a bracket: a destructuring pattern (`[stage] = ...`,
# `({ stage } = ...)`) or a member (`list[0] = ...`). See ``_target_names``.
_JS_PATTERN_END = re.compile(r"[\]}][\s)]*(?:=(?![=>])|(?P<note>(?=/\*)))")
_JS_BLOCK_COMMENT = re.compile(r"/\*(?:[^*]|\*(?!/)){0,400}\*/")
_JS_TYPE_TO_EQUALS = re.compile(rf"{_JS_TYPE}\s*(?:{_JS_EQUALS}|(?P<note>(?=/\*)))")
_JS_AFTER_NAME = re.compile(_JS_EQUALS)
_JS_AFTER_BRACKET = re.compile(r"=(?![=>])")
_JS_SPACE_OR_CLOSE = re.compile(r"[\s)]*")
_JS_SPACE = re.compile(r"\s*")


class _JsTarget(NamedTuple):
    """What ``_js_targets`` gives for a target with comments before its `=`, read like the
    ``re.Match`` it gives for the others."""

    name: str
    first: int
    last: int

    def group(self, _number: int = 1) -> str:
        return self.name

    def start(self) -> int:
        return self.first

    def end(self) -> int:
        return self.last


class _CommentRuns:
    """Where a run of block comments, whitespace and what else ``between`` takes ends. Each place
    is read once however many names stand in the comments."""

    def __init__(self, text: str, between: re.Pattern[str]) -> None:
        self.text = text
        self.between = between
        self.known: dict[int, tuple[int, bool] | None] = {}  # by where a comment ends

    def end(self, at: int) -> tuple[int, bool] | None:
        """The end of the run whose first comment starts at ``at``, and whether a `)` stands after
        its last comment; None when a comment in it is not closed soon enough."""
        read = []
        while True:
            comment = _JS_BLOCK_COMMENT.match(self.text, at)
            if comment is None:
                found = None
                break
            after = comment.end()
            if after in self.known:
                found = self.known[after]
                break
            read.append(after)
            gap = self.between.match(self.text, after)
            at = gap.end() if gap is not None else after
            if not self.text.startswith("/*", at):
                found = (at, ")" in self.text[after:at])
                break
        self.known.update(dict.fromkeys(read, found))
        return found


def _js_targets(text: str, pattern: re.Pattern[str]) -> list[re.Match[str] | _JsTarget]:
    """Every assignment target ``pattern`` finds (`_JS_ASSIGNMENT` or `_JS_PATTERN_END`), up to
    and with its `=`, with any number of comments and `)` before it."""
    if "/*" not in text:
        return list(pattern.finditer(text))
    named = pattern is _JS_ASSIGNMENT
    equals = _JS_AFTER_NAME if named else _JS_AFTER_BRACKET
    closing = _CommentRuns(text, _JS_SPACE_OR_CLOSE)
    spaces = _CommentRuns(text, _JS_SPACE)

    def past_comments(m: re.Match[str]) -> int | None:
        """Where the `=` of the target ``m``, read up to a comment, ends."""
        if named and m["type"]:
            run = spaces.end(m.end())
        else:
            run = closing.end(m.end())
            if named and run is not None and run[1] and text.startswith(":", run[0]):
                typed = _JS_TYPE_TO_EQUALS.match(text, run[0])
                if typed is None:
                    return None
                if typed["note"] is None:
                    return typed.end()
                run = spaces.end(typed.end())
        end = equals.match(text, run[0]) if run is not None else None
        return end.end() if end is not None else None

    found: list[re.Match[str] | _JsTarget] = []
    at: int | None = 0
    while at is not None:
        start, at = at, None
        for m in pattern.finditer(text, start):
            if m["note"] is None:
                found.append(m)
                continue
            end = past_comments(m)
            if end is not None:
                found.append(_JsTarget(m.group(1) if named else "", m.start(), end))
                at = end
            elif named and m["type"]:
                at = m.end(1)  # the annotation may hold a target of its own
            if at is not None:
                break
    return found


# A value given as a property of an object literal: `{ stage: value }`, `{ "stage": value }`.
_JS_PROPERTY_KEY = re.compile(
    r"[{,]\s*(?:([A-Za-z_$][\w$]{0,60})|(['\"])([A-Za-z_$][\w$]{0,60})\2)\s*:\s*$"
)
# A property of the global object is a global variable: `globalThis.stage` is `stage`.
_JS_GLOBAL_PROPERTY = re.compile(r"(?:globalThis|global|window|self)\.([A-Za-z_$][\w$]*)")
_JS_THROW = re.compile(r"throw(?![\w$])")
_JS_CATCH = re.compile(r"(?<![\w$])catch\s*\(\s*([A-Za-z_$][\w$]{0,60})\s*[):]")
_JS_PLAIN_IDENTIFIER = re.compile(r"(?<![\w$.])[A-Za-z_$][\w$]{0,60}")
_JS_DECLARATION_WORD = re.compile(r"(?<![\w$.])(?:const|let|var)$")
_JS_MEMBER_OBJECT = re.compile(r"(?<![\w$.])[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*$")
_JS_QUOTED_KEY = re.compile(r"\s*(['\"`])([A-Za-z_$][\w$]{0,60})\1\s*")


# Where an object literal's keys become variables (see ``_ObjectKeys``).
_JS_WITH_END = re.compile(r"(?<![\w$.])with\s*$")
_JS_OBJECT_ASSIGN_END = re.compile(r"(?<![\w$])Object\s*\.\s*assign\s*$")
_JS_GLOBAL_OBJECT_WORD = re.compile(r"(?<![\w$.])(?:globalThis|global|window|self)(?![\w$])")
_JS_CALLEE_END = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*$")
# Words that stand before a `(` without calling anything.
_JS_NOT_CALLEES = frozenset({
    "if", "while", "for", "switch", "catch", "with", "return", "typeof", "function", "await",
    "yield", "new", "in", "of", "void", "delete", "case", "do", "else", "throw",
})
_MAX_KEY_LEVELS = 8
_MAX_KEY_PATH = 3
# The methods that list an object's keys for a loop to walk: `Object.entries({ ... })`.
_JS_KEY_WALK_END = re.compile(
    r"(?<![\w$])(?:Object\s*\.\s*(?:keys|entries|getOwnPropertyNames)|Reflect\s*\.\s*ownKeys)\s*$"
)
_JS_IN_END = re.compile(r"(?<![\w$.])in\s*$")
# A name or a member path the value after it is assigned to: `cfg.scope = `.
_JS_ASSIGNED_PATH_END = re.compile(
    r"(?<![\w$.])([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*=\s*$"
)
_JS_RETURN_END = re.compile(r"(?<![\w$.])return\s*$")
_JS_ARROW_RETURNS_END = re.compile(
    r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\([^()]{0,200}\)|[A-Za-z_$][\w$]*)\s*"
    r"=>\s*\(\s*$"
)
_JS_DEFINE_PROPERTIES_END = re.compile(r"(?<![\w$])Object\s*\.\s*defineProperties\s*$")
# A global defined or set under a name: `Object.defineProperty(globalThis, "stage",`,
# `Reflect.set(globalThis, "stage",`, `globalThis.__defineGetter__("stage",`, the name also held
# in a constant (`const k = "stage"`). The first group is the object; the third is the name
# written out, the fourth a name holding it.
_KEY = r"(?:(['\"`])([A-Za-z_$][\w$]{0,60})\2|([A-Za-z_$][\w$]{0,60}))"
_JS_DEFINE_GLOBAL = re.compile(
    r"(?:(?:Object|Reflect)\s*\.\s*defineProperty|Reflect\s*\.\s*set)\s*\(\s*"
    r"([^,()]{1,80}?)\s*,\s*" + _KEY + r"\s*,"
)
_JS_DEFINE_GETTER = re.compile(
    r"(?<![\w$])([A-Za-z_$][\w$]{0,60})\s*\.\s*__define(?:Getter|Setter)__\s*\(\s*"
    + _KEY + r"\s*,"
)
# A constant holding a property name: `const k = "stage"`.
_JS_NAME_CONSTANT = (
    r"(?:const|let|var)\s+{}\s*=\s*(['\"`])([A-Za-z_$][\w$]{{0,60}})\1\s*(?=[;,\n])"
)


# The global object written as an expression: `Function("return this")()`, `(0, eval)("this")`.
# Read on the raw text, where the strings are.
_JS_GLOBAL_THIS_EXPR = re.compile(
    r"Function\s*\(\s*(['\"`])return\s+this;?\1\s*\)\s*\(\s*\)"
    r"|eval\s*\)\s*\(\s*(['\"`])this\2\s*\)"
)
# A global object word that is the value itself, not the owner of a member: `globalThis` in
# `x ? globalThis : window`, not in `self.postMessage`.
_JS_GLOBAL_VALUE = re.compile(r"(?:globalThis|global|window|self)(?![\w$.\[(])")
# `var g = this` at the start of a line: the top-level `this` of a script is the global object.
_JS_TOP_THIS = re.compile(r"(?m)^var[ \t]+([A-Za-z_$][\w$]*)[ \t]*=[ \t]*this[ \t]*(?=[;,\n]|$)")
_JS_NAME_GIVEN_START = re.compile(r"(?:(?:var|let|const)\s+)?([A-Za-z_$][\w$]*)\s*=(?![=>])")


class _ObjectKeys:
    """Where an object literal's keys become names code reads bare, for one file. ``view`` is
    the text with comments, regex literals and string contents blanked (same offsets); every
    file-wide lookup runs once, or once per name."""

    def __init__(self, text: str, view: str) -> None:
        self.text, self.view = text, view
        self._aliases: frozenset[str] | None = None
        self._computed_global: bool | None = None
        self._destructuring: dict[str, list[str]] = {}
        self._with: dict[str, bool] = {}
        self._walked: dict[str, bool] = {}

    def become_variables(self, brace: int, key: str) -> bool:
        """True if the keys of the object literal opening at ``brace`` may become names code
        reads bare: the literal is anywhere in the object of a `with (...)`, or held by a name
        that a `with (name)` takes; anywhere among the sources of an `Object.assign` whose target
        names the global object or a name given it; given straight to a function whose
        parameters destructure ``key`` (`go({ stage: x })` with `function go({ stage })`); or
        held by a name whose keys a loop copies onto the global object (`for (k in src)
        globalThis[k] = src[k]`). `{ cb: atob(data) }` anywhere else is a property."""
        view, at = self.view, brace
        for _ in range(_MAX_KEY_LEVELS):
            opener = _enclosing_opener(view, at, _MAX_DECLARATION_CHARS)
            if opener < 0:
                break
            if view[opener] == "(":
                before = view[max(0, opener - 200) : opener].rstrip()
                if _JS_WITH_END.search(before):
                    return True
                # `Object.entries({ stage: x })` / `for (k in { stage: x })` walked by a loop
                # that copies each key onto the global object.
                if (_JS_KEY_WALK_END.search(before) or (
                        before.endswith("for") and _JS_IN_END.search(view, opener, brace)
                )) and self.computed_global():
                    return True
                if _JS_OBJECT_ASSIGN_END.search(before):
                    parts = _top_level_parts(view, opener + 1, _balanced_end(view, opener + 1))
                    if parts and self.names_global(*parts[0]):
                        return True
                elif at == brace:
                    callee = _JS_CALLEE_END.search(before)
                    if callee is not None and callee.group(1) not in _JS_NOT_CALLEES and (
                        self.destructures(callee.group(1), key)
                    ):
                        return True
            at = opener
        name = self._held_path(brace)
        if name is None:
            return self._returned_into_with(brace)
        return self.taken_by_with(name) or (self.computed_global() and self.walked(name))

    def _held_path(self, brace: int) -> str | None:
        """The name, or the member path, that holds the object literal opening at ``brace``:
        `cfg` for `cfg = {`, `cfg.scope` for `cfg.scope = {` and for the literal under the key
        `scope` of `cfg = { scope: { ... } }`."""
        view, keys = self.view, []
        for _ in range(_MAX_KEY_PATH):
            held = _JS_ASSIGNED_PATH_END.search(view, max(0, brace - 100), brace)
            if held is not None:
                return ".".join([re.sub(r"\s+", "", held.group(1)), *reversed(keys)])
            key = _JS_PROPERTY_KEY.search(self.text, max(0, brace - 200), brace)
            if key is None:
                return None
            keys.append(key.group(1) or key.group(3))
            brace = (
                key.start() if view[key.start()] == "{"
                else _opening_brace(view, key.start() - 1)
            )
            if brace < 0:
                return None
        return None

    def _returned_into_with(self, brace: int) -> bool:
        """True if the object literal at ``brace`` is what a function returns (`function make()
        { return { ... }; }`, `const make = () => ({ ... })`) and a `with (make())` takes it."""
        view = self.view
        before = view[max(0, brace - 200) : brace]
        name = None
        if _JS_RETURN_END.search(before):
            heads = list(
                _JS_NAMED_FUNCTION.finditer(view, max(0, brace - _MAX_DECLARATION_CHARS), brace)
            )
            name = heads[-1].group(1) if heads else None
        else:
            arrow = _JS_ARROW_RETURNS_END.search(before)
            name = arrow.group(1) if arrow is not None else None
        if name is None:
            return False
        known = self._with.get(name + "()")
        if known is None:
            known = self._with[name + "()"] = any(
                _starts_a_word(view, m.start(), "_$.")
                for m in re.finditer(rf"with\s*\(\s*{re.escape(name)}\s*\(", view)
            )
        return known

    def defined_global_key(self, brace: int) -> str | None:
        """The key of the property the literal at ``brace`` describes, when that literal sits under
        the key in an `Object.defineProperties` of the global object: `stage` for `{ value: x }` in
        `Object.defineProperties(globalThis, { stage: { value: x } })`."""
        view = self.view
        key = _JS_PROPERTY_KEY.search(self.text, max(0, brace - 200), brace)
        if key is None:
            return None
        outer = key.start() if view[key.start()] == "{" else _opening_brace(view, key.start() - 1)
        opener = _enclosing_opener(view, outer, _MAX_DECLARATION_CHARS) if outer >= 0 else -1
        if opener < 0 or view[opener] != "(" or not _JS_DEFINE_PROPERTIES_END.search(
            view, max(0, opener - 60), opener
        ):
            return None
        parts = _top_level_parts(view, opener + 1, _balanced_end(view, opener + 1))
        if len(parts) < 2 or not parts[1][0] <= outer < parts[1][1]:
            return None
        return (key.group(1) or key.group(3)) if self.names_global(*parts[0]) else None

    def aliases(self) -> frozenset[str]:
        """Names given the global object: `const g = globalThis`, a choice between global
        objects (`g = typeof globalThis === "object" ? globalThis : window`, `g = global ||
        self`), `g = Function("return this")()`, and `var g = this` at the start of a line."""
        if self._aliases is not None:
            return self._aliases
        view, names = self.view, set()

        def given(at: int) -> None:
            """Adds the name a statement gives the global object written at ``at`` to."""
            floor = max(0, at - 200)
            begin = max(floor, *(view.rfind(c, floor, at) + 1 for c in ";\n{},"))
            while begin < at and view[begin].isspace():
                begin += 1
            m = _JS_NAME_GIVEN_START.match(view, begin, at)
            if m is None:
                return
            value = view[m.end() : at].strip()
            # `g = new Function("return this")()` is the global object as well.
            if not value or "?" in value or "||" in value or value == "new":
                names.add(m.group(1))

        for m in _JS_GLOBAL_VALUE.finditer(view):
            if _starts_a_word(view, m.start(), "_$."):
                given(m.start())
        for m in _JS_GLOBAL_THIS_EXPR.finditer(self.text):
            given(m.start())
        names.update(m.group(1) for m in _JS_TOP_THIS.finditer(view))
        self._aliases = frozenset(names)
        return self._aliases

    def names_global(self, start: int, end: int) -> bool:
        """True if the code at ``start:end`` names the global object or a name given it."""
        if _JS_GLOBAL_OBJECT_WORD.search(self.view, start, end):
            return True
        if _JS_GLOBAL_THIS_EXPR.search(self.text, start, end):
            return True
        code = self.view[start:end]
        return any(
            re.search(rf"(?<![\w$.]){re.escape(alias)}(?![\w$])", code)
            for alias in self.aliases()
        )

    def destructures(self, name: str, key: str) -> bool:
        """True if a function ``name`` is declared with a destructuring parameter that names
        ``key`` (`function go({ stage })`, `const go = ({ stage }) => ...`)."""
        lists = self._destructuring.get(name)
        if lists is None:
            lists = self._destructuring[name] = self._destructuring_parameters(name)
        word = re.compile(rf"(?<![\w$.]){re.escape(key)}(?![\w$])")
        return any(word.search(params) for params in lists)

    def _destructuring_parameters(self, name: str) -> list[str]:
        """The parameter lists of the declarations of ``name`` that destructure an object. The
        searches start on a literal (`function`, the name), so each is one fast pass."""
        view, word, found = self.view, re.escape(name), []
        heads = [
            *islice(re.finditer(rf"function\s*\*?\s*{word}\s*\(", view), _MAX_NAME_USES),
            *islice(
                re.finditer(rf"{word}\s*=\s*(?:async\s*)?(?:function\b[^(]{{0,60}})?\(", view),
                _MAX_NAME_USES,
            ),
        ]
        for m in heads:
            if not _starts_a_word(view, m.start(), "_$."):
                continue
            first_close = view.find(")", m.end(), m.end() + _FLOW_REACH)
            if first_close < 0 or view.find("{", m.end(), first_close) < 0:
                continue  # no `{` before the first `)`: no object pattern among the parameters
            found.append(view[m.end() : _balanced_end(view, m.end())])
        return found

    def taken_by_with(self, name: str) -> bool:
        """True if a `with (name)` statement takes ``name``."""
        known = self._with.get(name)
        if known is None:
            path = r"\s*\.\s*".join(map(re.escape, name.split(".")))
            known = self._with[name] = any(
                _starts_a_word(self.view, m.start(), "_$.")
                for m in re.finditer(rf"with\s*\(\s*{path}\s*\)", self.view)
            )
        return known

    def computed_global(self) -> bool:
        """True if the file assigns a computed property of the global object or a name given
        it (`globalThis[k] = ...`)."""
        if self._computed_global is None:
            owners = "|".join(
                ["globalThis", "global", "window", "self", *map(re.escape, self.aliases())]
            )
            # Also a property defined or set by a key that is not written out:
            # `Object.defineProperty(globalThis, k, ...)`, `Reflect.set(globalThis, k, v)`.
            self._computed_global = any(
                _starts_a_word(self.view, m.start(), "_$.")
                for m in re.finditer(
                    rf"(?:{owners})\s*\[[^\]]{{1,80}}\]\s*=(?![=>])"
                    rf"|(?:(?:Object|Reflect)\s*\.\s*defineProperty|Reflect\s*\.\s*set)\s*\(\s*"
                    rf"(?:{owners})\s*,\s*[A-Za-z_$]",
                    self.view,
                )
            )
        return self._computed_global

    def walked(self, name: str) -> bool:
        """True if the file walks the keys of ``name`` (`for (k in src)`, `Object.keys(src)`)."""
        known = self._walked.get(name)
        if known is None:
            word = re.escape(name)
            known = self._walked[name] = any(
                m.group().startswith("O") or _starts_a_word(self.view, m.start(), "_$.")
                for m in re.finditer(
                    rf"in\s+{word}(?![\w$.(])"
                    rf"|Object\s*\.\s*(?:keys|entries|getOwnPropertyNames)\s*\(\s*{word}\s*\)",
                    self.view,
                )
            )
        return known


def _opening_brace(text: str, at: int) -> int:
    """The `{` of the object literal that holds ``at`` (the `{` or `,` before a key), or -1."""
    depth = 0
    for i in range(at, max(-1, at - _MAX_DECLARATION_CHARS), -1):
        ch = text[i]
        if ch in ")]}":
            depth += 1
        elif ch in "([{":
            if depth == 0:
                return i if ch == "{" else -1
            depth -= 1
    return -1


_JS_ITEM_KEY = re.compile(
    r"\s*(?:\.\.\.\s*)?(?:([A-Za-z_$][\w$]{0,60})|(['\"])([A-Za-z_$][\w$]{0,60})\2)"
)


def _item_key(text: str, span: tuple[int, int]) -> tuple[str, bool]:
    """``(key, is_rest)`` of an object pattern or literal item: `k`, `k: v`, `"k": v`, `k = d`,
    `...rest` (empty key when it has none that can be read, such as `[expr]: v`)."""
    piece = text[span[0] : span[1]]
    m = _JS_ITEM_KEY.match(piece)
    if m is None:
        return "", False
    return (m.group(1) or m.group(3) or ""), piece.lstrip().startswith("...")


def _item_targets(text: str, span: tuple[int, int], *, keyed: bool) -> list[str]:
    """The names an item of a destructuring pattern binds: for `k: target` or `[target]` the
    names in the target, without a default value after `=`."""
    piece = _JS_QUOTED.sub(" ", text[span[0] : span[1]]).replace("...", "   ")
    if keyed and ":" in piece:
        piece = piece.split(":", 1)[1]
    depth = 0
    for i, ch in enumerate(piece):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "=" and depth == 0 and piece[i + 1 : i + 2] != ">":
            piece = piece[:i]
            break
    return _JS_PLAIN_IDENTIFIER.findall(piece)


def _matched_targets(
    text: str, view: str, regexes: Sequence[tuple[int, int]],
    opener: int, closer: int, value_at: int, end: int, offset: int,
    *, templates_read: bool = False,
) -> list[str] | None:
    """The names the declared destructuring pattern ``text[opener:closer + 1]`` gives the value
    at ``offset`` to, when the right side (from ``value_at`` to ``end``) is a literal of the same
    kind and nothing else (`const [a, b] = [x, y]`, `const { a, b } = { a: x, b: y }`): the name
    at the same position or under the same plain key (a `...rest` takes what is left). Split on
    ``view``, where comments, regex literals and strings are blanked (same offsets).

    None whenever that cannot be told, so the caller treats every name as holding the value: an
    assignment that is no declaration (`[b, a] = [a, b]` swaps values that are read again), a
    right side that is no literal, a spread, a computed key, a getter or method, a regex literal
    in either bracket (the lexer may have taken a division for one) or a template literal."""
    if not _JS_DECLARATION_WORD.search(view[max(0, opener - 40) : opener].rstrip()):
        return None
    while value_at < end and view[value_at].isspace():
        value_at += 1
    if value_at >= end or view[value_at] != view[opener]:
        return None
    value_close = _balanced_end(view, value_at + 1)
    if value_close >= end or view[value_close + 1 : end].strip():
        return None
    if any(s < value_close and e > opener for s, e in regexes):
        return None
    if not templates_read and "`" in text[opener : value_close + 1]:
        # A template's `${...}` may hold a `,` the view keeps as code: read the two brackets
        # again with every template blanked whole (its backticks kept), or not at all when the
        # templates cannot be told apart. The names are read from the same keys and positions.
        templates = _template_spans(text, opener, value_close + 1)
        if templates is None:
            return None
        base = max(0, opener - 40)
        local, local_text = list(view[base : value_close + 1]), list(text[base : value_close + 1])
        for s, e in templates:
            blank = "`" + " " * (e - s - 2) + "`"
            local[s - base : e - base] = local_text[s - base : e - base] = blank
        return _matched_targets(
            "".join(local_text), "".join(local), (), opener - base, closer - base,
            value_at - base, value_close + 1 - base, offset - base, templates_read=True,
        )
    values = _top_level_parts(view, value_at + 1, value_close)
    position = next((k for k, (s, e) in enumerate(values) if s <= offset < e), None)
    if position is None or any(
        view[s:e].lstrip().startswith("...") for s, e in values[: position + 1]
    ):
        return None
    targets = _top_level_parts(view, opener + 1, closer)
    if view[opener] == "[":
        for k, span in enumerate(targets):
            rest = view[span[0] : span[1]].lstrip().startswith("...")
            if k == position or (rest and k <= position):
                return _item_targets(view, span, keyed=False)
        return []
    if any(_JS_PROTO_KEY.match(text, s, e) for s, e in values):
        # `__proto__: {...}` makes the object the literal's prototype: its keys are read from
        # the literal too (`const { stage } = { __proto__: { stage: atob(x) } }`).
        return None
    key = _plain_key(text, values[position])
    if not key:
        return None
    rest_names: list[str] = []
    for span in targets:
        name, is_rest = _item_key(text, span)
        if is_rest:
            rest_names = _item_targets(view, span, keyed=False)
        elif name == key:
            return _item_targets(view, span, keyed=True)
    return rest_names


# A `__proto__` key with a value (not the shorthand), quoted or not.
_JS_PROTO_KEY = re.compile(r"\s*(?:__proto__|'__proto__'|\"__proto__\")\s*:")


def _template_spans(text: str, start: int, end: int) -> list[tuple[int, int]] | None:
    """The spans of the outermost template literals in ``text[start:end]``, each from its opening
    to its closing backtick, a template inside a `${...}` value included in its outer one. None
    when a string, comment or template is left open at ``end`` or a string runs past a line end:
    the caller cannot tell where its parts are."""
    spans: list[tuple[int, int]] = []
    values: list[int] = []  # per open `${`: the braces opened inside it, innermost last
    in_template, quote, outer, i = False, "", -1, start
    while i < end:
        ch = text[i]
        if in_template:
            if ch == "\\":
                i += 1
            elif ch == "`":
                in_template = False
                if not values:
                    spans.append((outer, i + 1))
            elif ch == "$" and text.startswith("{", i + 1):
                values.append(0)
                in_template = False
                i += 1
        elif quote:
            if ch == "\\":
                i += 1
            elif ch == quote:
                quote = ""
            elif ch == "\n":
                return None
        elif ch in "'\"":
            quote = ch
        elif ch == "/" and text.startswith("/", i + 1):
            newline = text.find("\n", i, end)
            if newline < 0:
                return None
            i = newline
        elif ch == "/" and text.startswith("*", i + 1):
            close = text.find("*/", i + 2, end)
            if close < 0:
                return None
            i = close + 1
        elif ch == "`":
            if not values:
                outer = i
            in_template = True
        elif values and ch == "{":
            values[-1] += 1
        elif values and ch == "}":
            if values[-1] == 0:
                values.pop()
                in_template = True
            else:
                values[-1] -= 1
        i += 1
    if in_template or quote or values:
        return None
    return spans


def _plain_key(text: str, span: tuple[int, int]) -> str:
    """The key of an object literal item that is a plain property, `k: v`, `"k": v` or the
    shorthand `k`; empty for a getter, a method, a computed key or anything else."""
    piece = text[span[0] : span[1]]
    m = _JS_ITEM_KEY.match(piece)
    if m is None or piece.lstrip().startswith("..."):
        return ""
    after = piece[m.end() :].lstrip()
    return (m.group(1) or m.group(3) or "") if after == "" or after.startswith(":") else ""


def _matching_opener(text: str, closer: int, reach: int | None = None) -> int:
    """The bracket that the one at ``closer`` closes, within ``reach`` characters (by default
    ``_MAX_DECLARATION_CHARS``), or -1."""
    reach = _MAX_DECLARATION_CHARS if reach is None else reach
    depth = 0
    for i in range(closer, max(-1, closer - reach), -1):
        ch = text[i]
        if ch in ")]}":
            depth += 1
        elif ch in "([{":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _paired_close(
    text: str, view: str, regexes: Sequence[tuple[int, int]], regex_starts: Sequence[int],
    opener: int, reach: int,
) -> tuple[int, bool]:
    """Where the `{` at ``opener`` closes by ``_balanced_end`` on the text, and whether both
    readers pair that block alike: the code view closes it at the same place, no `/` stands in the
    view of the block (a regex literal the lexer took for a division would show brackets that are
    not code), and no regex literal the lexer found there holds a bracket (a division it took for
    one would hide brackets that are). ``regex_starts`` are the starts of ``regexes``."""
    close = _balanced_end(text, opener + 1, reach=reach)
    if close >= len(text) or text[close] != "}" or view[close] != "}":
        return close, False
    if _matching_opener(view, close, close - opener + 1) != opener:
        return close, False
    if "/" in view[opener:close]:
        return close, False
    k = bisect.bisect_left(regex_starts, opener)
    if k > 0 and regexes[k - 1][1] > opener:
        k -= 1
    while k < len(regexes) and regexes[k][0] < close:
        start, end = regexes[k]
        if _BRACKET_CHARS & set(text[start:end]):
            return close, False
        k += 1
    return close, True


def _target_names(
    text: str, closer: int, value_at: int, end: int, offset: int,
    view: str | None = None, regexes: Sequence[tuple[int, int]] = (),
) -> list[str]:
    """The names an assignment target that ends with the bracket at ``closer`` gives the value at
    ``offset`` to (the right side runs from ``value_at`` to ``end``): for a destructuring pattern
    the name matched by position or key when the right side is a literal of the same kind
    (``_matched_targets``), else every name in it; for a member (`list[0]`,
    `globalThis["stage"]`) the object and, with a quoted key, the property (`globalThis.stage`).
    Empty when the opening bracket is not found within ``_MAX_DECLARATION_CHARS``."""
    opener = _matching_opener(text, closer)
    if opener < 0 or text[opener] not in "[{":
        return []
    before = text[max(0, opener - 200) : opener].rstrip()
    last = before[-1:]
    if text[opener] == "[" and (last.isalnum() or last in ("_", "$")) and not (
        _JS_DECLARATION_WORD.search(before)
    ):
        owner = _JS_MEMBER_OBJECT.search(before)
        if owner is None:
            return []
        name = re.sub(r"\s+", "", owner.group())
        key = _JS_QUOTED_KEY.fullmatch(text, opener + 1, closer)
        return [name, f"{name}.{key.group(2)}"] if key is not None else [name]
    if last in (")", "]"):
        return []  # a member of a call's result or an element: `f()[0] = ...`
    matched = _matched_targets(
        text, text if view is None else view, regexes, opener, closer, value_at, end, offset
    )
    if matched is not None:
        return matched[:_MAX_FLOW_NAMES]
    pattern = _JS_QUOTED.sub(" ", text[opener + 1 : closer])
    return _JS_PLAIN_IDENTIFIER.findall(pattern)[:_MAX_FLOW_NAMES]


# A named function: its parameter list opens at the end of the match.
_JS_FUNCTION = re.compile(
    r"\bfunction\s+([A-Za-z_$][\w$]*)\s*\(|"
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\("
)
# After the parameter list: a return type, then a `{` body or an arrow.
_JS_FUNCTION_BODY = re.compile(r"\s*(?::[^={\n]{1,60})?\s*(=>)?\s*(\{)?")
_JS_NAME = re.compile(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*")
_JS_QUOTED = re.compile(r"'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"")
_JS_TEMPLATE = re.compile(r"`[^`]{0,2000}`")
_JS_TEMPLATE_VALUE = re.compile(r"\$\{([^}]*)\}")
_JS_WRITE_FILE = re.compile(r"\bwriteFile(?:Sync)?\s*\(")
# A function declared under that name (`writeFile(path, text) { ... }` in an object or class of a
# bundled library, `function writeFile(path, text)`): the brackets hold its parameters, and it
# writes nothing there. A call cannot be followed by `{` on the same line.
_JS_DECLARED_BODY = re.compile(r"[ \t]{0,20}\{")
_JS_FUNCTION_WORD = re.compile(r"\bfunction\s{0,20}\*?\s{0,20}$")
_JS_LAUNCH = re.compile(r"\b(?:spawn|spawnSync|execFile|execFileSync|exec|execSync|fork)\s*\(")
# Loading a file as a module runs it: `require(target)`, `import(target)`,
# `createRequire(url)(target)`.
_JS_LOAD = re.compile(
    r"(?<![\w$.])(?:require|import)\s*\(|\bcreateRequire\s*\([^()\n]{0,100}\)\s*\("
)
# A decoded file is run when it is the program, or the script an interpreter is given (flags may
# come first). A fixed script that gets it as input (`spawn("python3", ["convert.py", tmp])`) does
# not run it.
_JS_RUN_FILE_PREFIX = (
    r"(?:process\.execPath|['\"`](?:[\w.:/\\-]*[/\\])?"
    r"(?:node|nodejs|python[\d.]*|pwsh|powershell|sh|bash|zsh|cmd)(?:\.exe)?\b)?"
    # A separator after each flag: with an optional one, `[\w-]+` and the next flag split a run
    # like `-a-a-a` every possible way, exponential in its length (security review 2026-11-21).
    r"[\s\"'`,\[+]*(?:-[\w-]+[\s\"'`,+]+)*(?:\$\{)?"
)
# A decompression (not a base64/hex decode) whose input is a file read from disk right there.
_JS_DECOMPRESS = re.compile(
    r"(?:gunzipSync|gunzip|inflateSync|inflate|brotliDecompressSync|unzipSync)"
)
_JS_READ_FILE_ARG = re.compile(r"\s*(?:await\s+)?(?:[\w$]+\.)*readFile(?:Sync)?\s*\(")
_DECODE_SPAWN_SUFFIXES = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")
_DECRYPT_EXEC_SUFFIXES = (".py", ".pyw", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
# Matches looked at per file for one in code; past this a file of comments is not read further.
_MAX_CODE_TRIES = 200


# Names followed from the decodes of one file, and the uses of each one looked at: enough for a
# loader, and a bound on what a large bundle can cost.
_MAX_FLOW_NAMES = 16
_MAX_NAME_USES = 64
# Reads one flow with strict scopes follows in all: it follows each declaration of a name, not
# only the first.
_MAX_STRICT_FLOW_STEPS = 8 * _MAX_FLOW_NAMES * _MAX_NAME_USES
# Copies of a sink's name checked per file (each check reads the file once).
_MAX_COPIES = 1000


def _matches_in_code(f: IndexedFile, pattern: re.Pattern[str]) -> Iterator[re.Match[str]]:
    """The matches of ``pattern`` that are code: not in a comment or a string literal."""
    return _only_code(f, quick(pattern, f.text).finditer(f.text))


def _only_code(f: IndexedFile, matches: Iterator[re.Match[str]]) -> Iterator[re.Match[str]]:
    for k, m in enumerate(matches):
        if k >= _MAX_CODE_TRIES:
            return
        at = m.start()
        if not (f.in_comment(at) or f.in_string(at) or f.in_c_comment(at) or f.in_c_string(at)):
            yield m


def _first_in_code(f: IndexedFile, pattern: re.Pattern[str]) -> re.Match[str] | None:
    """The first match of ``pattern`` that is code: not in a comment or a string literal."""
    return next(_matches_in_code(f, pattern), None)


def _balanced_end(
    text: str, start: int, *, statement: bool = False, reach: int = _FLOW_REACH
) -> int:
    """Where the bracket opened just before ``start`` closes, or with ``statement`` where the
    statement starting at ``start`` ends. Skips quoted strings and the text of a template literal,
    whose ``${...}`` values are read as code. Gives up ``reach`` characters on (by default
    ``_FLOW_REACH``).

    A quote in a template's text opens no string: read as one, the apostrophe of
    `` `karagoz's runner did not answer` `` hid the call's closing brackets, and the arguments of a
    timer ran on to a decode compared by an HMAC check thirty lines below (fresh sample,
    2026-12-14). Comments and regex literals are skipped too, so a backtick in one
    (`.replace(/`/g, '')`, `// drop the ` mark`) opens no template that would hide the brackets
    after it (boundary review, 2026-12-14)."""
    stop = min(len(text), start + reach)
    floor = 0 if statement else 1
    depth = floor
    quote = ""
    in_template = False
    values: list[int] = []  # the depth outside each open `${`, innermost last
    parens: list[bool] = []  # per open `(`: does it open an if/while/for/with header
    header_closes: set[int] = set()  # the `)` of such headers: a `/` after one opens a regex
    dead: set[int] = set()  # see file_index._js_regex_end
    i = start
    while i < stop:
        ch = text[i]
        if in_template:
            if ch == "\\":
                i += 1
            elif ch == "`":
                in_template = False
            elif ch == "$" and text.startswith("{", i + 1):
                values.append(depth)
                depth += 1
                in_template = False
                i += 1
            i += 1
            continue
        if quote:
            if ch == "\\":
                i += 1
            elif ch == quote or ch == "\n":
                quote = ""
        elif ch in "'\"":
            quote = ch
        elif ch == "/" and text.startswith("/", i + 1):
            newline = text.find("\n", i, stop)
            i = stop if newline < 0 else newline  # the newline itself is read next
            continue
        elif ch == "/" and text.startswith("*", i + 1):
            close = text.find("*/", i + 2, stop)
            i = stop if close < 0 else close + 2
            continue
        elif ch == "/" and (
            regex_end := _js_regex_end(text, i, header_closes, dead)
        ) is not None:
            i = regex_end
            continue
        elif ch == "`":
            in_template = True
        elif ch == "}" and values and depth - 1 == values[-1]:
            depth = values.pop()  # the `${...}` value ends: back in the template's text
            in_template = True
        elif ch in "([{":
            if ch == "(":
                parens.append(_js_opens_statement_header(text, i))
            depth += 1
        elif ch in ")]}":
            if ch == ")" and parens and parens.pop():
                header_closes.add(i)
            depth -= 1
            if depth < floor:
                return i
        elif statement and depth == 0 and (
            ch == ";" or (ch == "\n" and not _statement_continues(text, i))
        ):
            return i
        i += 1
    return stop


def _statement_continues(text: str, newline: int) -> bool:
    """True if the statement goes on past this line: `zlib` then `.gunzipSync(x)`, or `x =`."""
    before = text[max(0, newline - 80) : newline].rstrip()
    after = text[newline + 1 : newline + 81].lstrip()
    return before[-1:] in tuple("=+,(&|?:") or after[:1] in tuple(".?:+|&,")


def _expression_names(code: str) -> set[str]:
    """The names an expression reads, each dotted name with its prefixes (``a.b``, ``a``).

    Strings hold no names: the ``e`` of a ``"-e"`` flag is not a variable called ``e``. Of a
    template literal only the ``${...}`` values count.
    """
    code = _JS_QUOTED.sub(" ", code)
    # Padded, so a tag before the template (`String.raw`) does not run into its first value.
    code = _JS_TEMPLATE.sub(
        lambda m: " " + " ".join(_JS_TEMPLATE_VALUE.findall(m.group())) + " ", code
    )
    names: set[str] = set()
    for m in _JS_NAME.finditer(code):
        parts = m.group().split(".")
        names.update(".".join(parts[: k + 1]) for k in range(len(parts)))
    return names


# `var s =` / `let s =` / `const s =` right before the name: the name's own declaration. A later
# name of a declaration list (`var a = 1, s = ...`) is not read as one and keeps its reach.
_JS_DECLARED_AS = re.compile(r"\b(var|let|const)\s+$")
# `for await (...) {` is a loop too: its block is no function body.
_JS_CONTROL_WORD = re.compile(r"\b(?:if|for(?:\s+await)?|while|switch|catch|with)\s*$")
_MAX_SCOPE_LEVELS = 12
_SCOPE_REACH = 60_000
# The characters ``_SinkNames._declared_body`` reads per file to scope a function's own sink
# names; past it, names count file-wide.
_MAX_LOCAL_SCOPE_READ = 2_000_000
# `let` / `const` / `var` right before a name (spaces or tabs between, not a line break).
_JS_DECLARED_JUST_BEFORE = re.compile(r"(?<![\w$.])(?:let|const|var)[ \t]+$")
_JS_DECLARING_WORDS = ("let", "const", "var")
# What follows such a word that declares: a name or a pattern. Not an operator (`let = 5, $ =
# Function` and `let in o, ...` read `let` as a plain name in sloppy code).
_JS_DECLARED_ENTRY = re.compile(r"[ \t]*[\[{]|[ \t]+(?!(?:in|instanceof)(?![\w$]))[A-Za-z_$]")


def _enclosing_opener(code: str, at: int, reach: int = _SCOPE_REACH) -> int:
    """Index of the bracket that encloses ``at`` in a blanked view, or -1 within ``reach``."""
    depth = 0
    for i in range(at - 1, max(0, at - reach) - 1, -1):
        ch = code[i]
        if ch in ")]}":
            depth += 1
        elif ch in "([{":
            if depth == 0:
                return i
            depth -= 1
    return -1


def _opens_function_body(code: str, brace: int) -> bool:
    """True if the ``{`` at ``brace`` opens a function body: it follows `=>`, or a parameter list
    that no control word (`if (...) {`, `for (...) {`) stands in front of."""
    i = brace - 1
    while i >= 0 and code[i].isspace():
        i -= 1
    if i >= 1 and code[i - 1 : i + 1] == "=>":
        return True
    if i < 0 or code[i] != ")":
        return False
    depth = 0
    for j in range(i, max(0, i - _SCOPE_REACH) - 1, -1):
        ch = code[j]
        if ch == ")":
            depth += 1
        elif ch == "(":
            depth -= 1
            if depth == 0:
                return _JS_CONTROL_WORD.search(code, max(0, j - 20), j) is None
    return False


def _closes_before(code: str, brace: int, before: int) -> bool:
    """True if the bracket opened at ``brace`` closes before ``before``."""
    depth = 0
    for i in range(brace, min(before, len(code))):
        ch = code[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                return True
    return False


_BRACKET = re.compile(r"[()\[\]{}]")
_BRACKET_CHARS = frozenset("()[]{}")
# Line ends JavaScript knows and the lexer behind the code view does not.
_JS_OTHER_LINE_ENDS = re.compile("[  ]|\r(?!\n)")


def _code_view(f: IndexedFile) -> str:
    """``f.c_code_view()``, read once per file while this scanner runs (``ObfuscationScanner.scan``
    drops it after): several passes ask for it."""
    cached = f.scanner_cache.get(_CODE_VIEW_KEY)
    if not isinstance(cached, str):
        cached = f.scanner_cache[_CODE_VIEW_KEY] = f.c_code_view()
    return cached


_CODE_VIEW_KEY = "obfuscation.code_view"
_CACHE_PREFIX = "obfuscation."


def _bracket_view(f: IndexedFile) -> tuple[str, Sequence[tuple[int, int]]] | None:
    """The code view of ``f`` and its regex literals, to pair brackets and read declarations on;
    None for markup (`.jsx`, `.tsx`), whose text between tags the lexer cannot tell from code.
    Line ends JavaScript knows and the lexer does not (U+2028, U+2029, a lone CR) are read as the
    line ends they are: the file is lexed again with them written as `\\n` (same offsets), so one
    such character in a comment does not leave the rest of the file unread. Read once per file."""
    if f.suffix in (".jsx", ".tsx"):
        return None
    cached = f.scanner_cache.get(_BRACKET_VIEW_KEY)
    if isinstance(cached, tuple):
        return cached
    if _JS_OTHER_LINE_ENDS.search(f.text):
        text = _JS_OTHER_LINE_ENDS.sub("\n", f.text)
        comments, strings, regexes = _c_code_spans(text, f.suffix)
        chars = list(text)
        for start, end in (*comments, *regexes, *((s + 1, e - 1) for s, e in strings)):
            for i in range(start, min(end, len(chars))):
                if chars[i] != "\n":
                    chars[i] = " "
        view: tuple[str, Sequence[tuple[int, int]]] = ("".join(chars), regexes)
    else:
        view = (_code_view(f), f.c_regex_spans())
    f.scanner_cache[_BRACKET_VIEW_KEY] = view
    return view


_BRACKET_VIEW_KEY = "obfuscation.bracket_view"


def _plain_code_view(f: IndexedFile) -> str:
    """The code view of ``f`` when its brackets can be paired on it (``_bracket_view``), else "":
    not for markup (`.jsx`, `.tsx`, a tag or an HTML-like comment). Read once per file: a caller
    asks for it per variable, and each check reads the whole file."""
    cached = f.scanner_cache.get("obfuscation.plain_code")
    if isinstance(cached, str):
        return cached
    view = _bracket_view(f)
    code = "" if view is None or _JS_NOT_PLAIN_CODE.search(view[0]) else view[0]
    f.scanner_cache["obfuscation.plain_code"] = code
    return code


def _declared_scope_closes_before(
    f: IndexedFile, at: int, kind: str, before: int, code: str | None = None
) -> bool:
    """True if the variable declared at ``at`` (`let n = ...`, ``kind`` its keyword) has gone out
    of scope before ``before``: the block of a `let` / `const`, the function body of a `var`, closes
    in between, so a name read at ``before`` is another variable (a bundle reuses one-letter names
    in every function).

    The brackets are paired on the code view, which is as right as its lexer, so the answer is no
    wherever it may have misread: markup, unusual line ends, a `/` it took for a division inside
    the scope (it may open a regex literal whose brackets would then count), or a regex literal
    there with a bracket in it (it may be a division, whose neighbours would then count).

    ``code`` is the file's code view when the caller has already checked it is plain code (see
    ``_plain_code_view``); a caller asking many times passes it to read the file once."""
    if code is None:
        code = _plain_code_view(f)
    if not code:
        return False
    for _ in range(_MAX_SCOPE_LEVELS):
        opener = _enclosing_opener(code, at)
        if opener < 0:
            return False
        at = opener
        if code[opener] != "{" or (kind == "var" and not _opens_function_body(code, opener)):
            continue
        if not _closes_before(code, opener, before):
            return False
        closer, depth = opener, 0
        for closer in range(opener, before):
            if code[closer] in "([{":
                depth += 1
            elif code[closer] in ")]}":
                depth -= 1
                if depth == 0:
                    break
        if "/" in code[opener:closer]:
            return False
        return not any(
            start < closer and end > opener and _BRACKET_CHARS & set(f.text[start:end])
            for start, end in f.c_regex_spans()
        )
    return False


_JS_LEXICAL =re.compile(r"(?<![\w$.])(?:let|const)\s{1,20}([A-Za-z_$][\w$]{0,60})")
_JS_NEXT_DECLARATOR = re.compile(r"\s{0,20}([A-Za-z_$][\w$]{0,60})")
_JS_FUNCTION_PARAMS = re.compile(
    r"(?<![\w$.])function\s{0,20}\*?\s{0,20}(?:[A-Za-z_$][\w$]{0,60})?\s{0,20}\("
)
_JS_PARAM = re.compile(r"\s{0,20}(?:\.\.\.)?\s{0,20}([A-Za-z_$][\w$]{0,60})\s{0,20}(?=[,)=])")
_JS_ARROW_BODY = re.compile(r"\s{0,20}=>\s{0,20}\{")
_JS_PLAIN_BODY = re.compile(r"\s{0,20}\{")
_JS_ONE_PARAM_ARROW = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]{0,60})\s{0,20}=>\s{0,20}\{")
# Text the lexer behind the code view does not read as JavaScript does: markup (a JSX tag, which
# opens after anything but an operand; `i++<n` and `a<<b` are comparisons and shifts) and an
# HTML-like comment. A `-->` closes one only first on its line; elsewhere (`while (i --> 0)`) it is
# a decrement and a comparison.
_JS_NOT_PLAIN_CODE = re.compile(
    r"(?:^|(?<![\w$)\]\"'`<\s])(?<!\+\+)(?<!--))\s{0,20}<[A-Za-z_$]|</|/>|<!--|(?m:^[ \t]*-->)"
)
_MAX_DECLARATION_CHARS = 2000


class _Shadows:
    """The names each ``{ ... }`` of a file declares for itself: ``let`` / ``const`` written
    directly in a block, and the parameters of a ``function`` or an arrow function for its body.

    Inside such a block the name is that block's own variable. A bundle gives hundreds of
    unrelated functions the same one-letter names, and a value followed by name alone walked
    from an HTTP client's response through them to a polyfill's ``Function(...)`` 16,000
    characters on.

    A name must never be taken for re-declared where it is not (that would hide a real flow), so
    only what JavaScript itself scopes is read: never ``var``, a ``for (let ...)`` head, a method's
    parameters, a destructuring pattern or an arrow after a ``:`` (a TypeScript return type). The
    brackets are paired on ``code``, the file's code view (strings, comments and regex literals
    blanked), which is as right as its lexer. So the table answers "no" wherever that lexer may
    have misread: in a file with markup or unusual line ends, and when a ``/`` (a division, or a
    regex literal it took for one or the other way round; ``regexes`` are the ones it found)
    stands between the value and the read.
    """

    def __init__(
        self, code: str, regexes: Sequence[tuple[int, int]] = (), *, brackets_only: bool = False
    ) -> None:
        """``brackets_only`` pairs the brackets and reads no declaration."""
        self.code = code
        self.opens: list[int] = []
        self.closes: list[int] = []
        self.parent: list[int] = []
        self.at: dict[int, int] = {}  # offset of an opening bracket -> its index
        # block -> name -> where the block declares it; and every such place.
        self.declared: dict[int, dict[str, int]] = {}
        self.sites: set[int] = set()
        self.slashes: list[int] = []
        self._tokens: list[int] = []
        self._token_at: list[int] = []
        self._after: list[int] = []
        if _JS_NOT_PLAIN_CODE.search(code):
            return
        if not brackets_only:
            self.slashes = sorted(
                {m.start() for m in re.finditer("/", code)} | {start for start, _ in regexes}
            )
        stack: list[int] = []
        for m in _BRACKET.finditer(code):
            if m.group() in "([{":
                self.at[m.start()] = len(self.opens)
                self.parent.append(stack[-1] if stack else -1)
                self.opens.append(m.start())
                self.closes.append(len(code))
                stack.append(len(self.opens) - 1)
                self._token_at.append(stack[-1])
            elif stack:
                closed = stack.pop()
                self.closes[closed] = m.start()
                self._token_at.append(closed)
            else:
                continue
            # Each bracket, the pair it belongs to, and the pair holding what follows it.
            self._tokens.append(m.start())
            self._after.append(stack[-1] if stack else -1)
        if brackets_only:
            return
        for m in _JS_LEXICAL.finditer(code):
            block = self._around(m.start())
            if block >= 0 and code[self.opens[block]] == "{":
                self._declarators(block, m)
        for m in _JS_FUNCTION_PARAMS.finditer(code):
            params = self.at.get(m.end() - 1)
            if params is not None:
                self._parameters(params, _JS_PLAIN_BODY)
        # After a `:` the brackets or the name may be a TypeScript return type (`(x): (t) => {`),
        # which declares nothing; an arrow that is an object's property is left unread with it.
        for m in _JS_ARROW_BODY.finditer(code):
            if m.start() and code[m.start() - 1] == ")":
                params = self._around(m.start() - 1)
                if (params >= 0 and self.closes[params] == m.start() - 1
                        and code[self.opens[params]] == "("
                        and not self._after_colon(self.opens[params])):
                    self._parameters(params, _JS_ARROW_BODY)
        for m in _JS_ONE_PARAM_ARROW.finditer(code):
            body = self.at.get(m.end() - 1)
            if body is not None and not self._after_colon(m.start()):
                self._declare(body, m.group(1), m.start(1))

    def _declare(self, block: int, name: str, at: int) -> None:
        self.declared.setdefault(block, {})[name] = at
        self.sites.add(at)

    def _after_colon(self, pos: int) -> bool:
        return self.code[max(0, pos - 40) : pos].rstrip()[-1:] == ":"

    def _around(self, pos: int) -> int:
        """The index of the innermost bracket pair holding ``pos`` (its brackets included), or -1
        at the top level. One lookup: a walk up from the last bracket opened before ``pos`` took
        as many steps as pairs closed in between (a deep nest closed, then read after it)."""
        k = bisect.bisect_right(self._tokens, pos) - 1
        if k < 0:
            return -1
        return self._token_at[k] if self._tokens[k] == pos else self._after[k]

    def _declarators(self, block: int, first: re.Match[str]) -> None:
        """``let a = f(x), b`` on one line: the first name, then each after a top-level comma.
        A line break ends it, since the next line may be another statement."""
        self._declare(block, first.group(1), first.start(1))
        code, depth = self.code, 0
        for i in range(first.end(), min(len(code), first.end() + _MAX_DECLARATION_CHARS)):
            ch = code[i]
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
                if depth < 0:
                    return
            elif ch in ";\n":
                return
            elif ch == "," and depth == 0:
                following = _JS_NEXT_DECLARATOR.match(code, i + 1)
                if following is not None:
                    self._declare(block, following.group(1), following.start(1))

    def _parameters(self, params: int, body_opens: re.Pattern[str]) -> None:
        """Record the plain names of the parameter list ``params`` for the body after it."""
        code, close = self.code, self.closes[params]
        opened = body_opens.match(code, close + 1)
        body = self.at.get(opened.end() - 1) if opened else None
        if body is None or close - self.opens[params] > _MAX_DECLARATION_CHARS:
            return
        depth, i = 0, self.opens[params] + 1
        expect = True  # at the start of a parameter
        while i < close:
            ch = code[i]
            if expect and depth == 0:
                name = _JS_PARAM.match(code, i)
                if name is not None:
                    self._declare(body, name.group(1), name.start(1))
                expect = False
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            elif ch == "," and depth == 0:
                expect = True
            i += 1

    def _clear(self, start: int, end: int) -> bool:
        """True if no ``/`` stands in ``code[start:end]``."""
        k = bisect.bisect_left(self.slashes, start)
        return k == len(self.slashes) or self.slashes[k] >= end

    def redeclared(self, name: str, held_at: int, use: int) -> bool:
        """True if ``name`` read at ``use`` is not the variable given the value at ``held_at``:
        the place is itself a later declaration of the name, or a block around it that does not
        hold ``held_at`` declares the name (a block's ``let``, a function's parameter)."""
        if not self.opens or use <= held_at:
            return False
        if use in self.sites:
            return self._clear(held_at, use)
        base = name.partition(".")[0]  # `t.next` in a block with its own `t`
        block = self._around(use)
        while block >= 0:
            if self.opens[block] <= held_at <= self.closes[block]:
                return False
            at = self.declared.get(block, {}).get(base)
            if at is not None:
                return self._clear(held_at, max(use, at))
            block = self.parent[block]
        return False


@dataclass
class _DecodeFlow:
    """Where the decoded values of one file go. ``names`` maps a name that holds one to the offset
    from which it does (-1 for a function, which is hoisted) and the span of its decode. The same
    flow follows any other value by where it starts (a network response: see node_fetch_exec).
    ``reach`` bounds how far past the point a name got the value a read of that name still counts
    (None: to the end of the file), for callers whose sinks are common in bundled code, where a
    one-letter name means something else a few thousand characters on."""

    text: str
    decodes: list[tuple[int, int]]
    names: dict[str, tuple[int, tuple[int, int]]] = field(default_factory=dict)
    reach: int | None = None
    # Gives the source with strings, comments and regex literals blanked (same offsets). With it,
    # a name that got the value in its own declaration is not read past the end of the scope it
    # was declared in: in a bundle one module's `var s = ...` and another module's `s` are two
    # variables (see ``_out_of_scope``).
    code_view: Callable[[], str] | None = None
    shadows: _Shadows | None = None
    # Gives ``text`` with comments, regex literals and string contents blanked (same offsets) and
    # the regex literal spans: the arguments of a sink and a destructuring are split on it, so a
    # `?`, `,` or `[` in a comment or a regex does not count. Without it, ``text``.
    parse_view: Callable[[], tuple[str, list[tuple[int, int]]]] | None = None
    # True for an offset that is text, not code: inside a comment, or inside a string literal
    # outside its `${...}`. A name written there is not a read (`split("// ---- cli ----")` does
    # not read `cli`). Without it every occurrence counts.
    not_code: Callable[[int], bool] | None = None
    # Gives the regex literal spans of ``code_view``. With both, scopes are strict: the reads of a
    # name past the scope of its own declaration are not followed either (a copy made there is
    # another variable's), each later declaration of the name is followed within its own scope,
    # and a scope counts as closed only where both readers pair its brackets alike
    # (``_paired_close``). A bundle gives a hundred functions the same `t`; one decode in a
    # schema validator otherwise reached a write and a launch in unrelated modules.
    regex_spans: Callable[[], Sequence[tuple[int, int]]] | None = None
    # True for an offset inside a comment. `// const x = atob(...)` above a helper is no
    # assignment, yet with no `;` it reached over the helper and took its decode.
    comment_at: Callable[[int], bool] | None = None

    def parsed(self) -> tuple[str, list[tuple[int, int]]]:
        """``parse_view()``, read once."""
        if self._parsed is None:
            self._parsed = self.parse_view() if self.parse_view is not None else (self.text, [])
        return self._parsed

    def __post_init__(self) -> None:
        self._parsed: tuple[str, list[tuple[int, int]]] | None = None
        self._keys: _ObjectKeys | None = None
        self.declared: dict[str, tuple[str, int]] = {}
        self.again: dict[str, list[tuple[int, tuple[int, int], tuple[str, int]]]] = {}
        self._code: str | None = None
        self.assignments = _js_targets(self.text, _JS_ASSIGNMENT)
        self.functions = list(_JS_FUNCTION.finditer(self.text))
        self.decode_starts = [start for start, _ in self.decodes]
        self.assignment_starts = [m.start() for m in self.assignments]
        self.function_starts = [m.start() for m in self.functions]
        self.statement_ends: dict[int, int] = {}
        self._patterns: list[re.Match[str] | _JsTarget] | None = None
        self._pattern_ends: list[int] = []
        # Strict scopes: declaration -> where its scope closes (None: it does not, or cannot be
        # told to), the regex literals and their starts, and the reads left to follow.
        self._scope_close: dict[tuple[str, int], int | None] = {}
        self._regexes: tuple[Sequence[tuple[int, int]], list[int]] | None = None
        self._steps = _MAX_STRICT_FLOW_STEPS

    def _assignment_before(self, offset: int) -> re.Match[str] | _JsTarget | None:
        """The last assignment in code that starts at or before ``offset``."""
        k = bisect.bisect_right(self.assignment_starts, offset) - 1
        if k >= 0 and self.comment_at is not None and self.comment_at(
                self.assignment_starts[k]):
            # Rare: the ones in comments are left out for good, in one pass.
            self.assignments = [
                m for m in self.assignments if not self.comment_at(m.start())]
            self.assignment_starts = [m.start() for m in self.assignments]
            k = bisect.bisect_right(self.assignment_starts, offset) - 1
        return self.assignments[k] if k >= 0 else None

    def holders(self, offset: int) -> list[tuple[str, int]]:
        """Every name the value at ``offset`` lands in, each with the offset it holds it from:
        the target of an assignment (``_holder``), the names of a destructuring pattern
        (`[stage] = [value]`, `({ stage } = { stage: value })`) or the object of a member
        assignment (`list[0] = value`), the key the value is given in an object literal (which
        `with` and `Object.assign(globalThis, ...)` turn into a variable), and the parameter of the
        `catch` that a `throw` of it lands in. A property of the global object (`globalThis.stage`)
        is also the global variable of that name."""
        found: list[tuple[str, int]] = []
        held = self._holder(offset)
        if held is not None:
            found.append(held)
        found += self._pattern_targets(offset)
        key = _JS_PROPERTY_KEY.search(self.text, max(0, offset - 200), offset)
        if key is not None:
            view = self.parsed()[0]
            name = key.group(1) or key.group(3)
            brace = key.start() if view[key.start()] == "{" else _opening_brace(
                view, key.start() - 1
            )
            if self._keys is None:
                self._keys = _ObjectKeys(self.text, view)
            if brace >= 0 and self._keys.become_variables(brace, name):
                found.append((name, offset))
            elif brace >= 0 and name in ("value", "get"):
                # `Object.defineProperties(globalThis, { stage: { value: x } })`
                defined = self._keys.defined_global_key(brace)
                if defined is not None:
                    found.append((defined, offset))
        found += self._defined_global(offset)
        found += self._caught(offset)
        found += [
            (glob.group(1), since) for name, since in found
            if (glob := _JS_GLOBAL_PROPERTY.fullmatch(name)) is not None
        ]
        # `o.stage = x` with a `with (o)` statement: inside it `stage` is that property.
        for name, since in list(found):
            owner, dot, key = name.rpartition(".")
            if dot and self._object_keys().taken_by_with(owner):
                found.append((key, since))
        return found

    def _object_keys(self) -> _ObjectKeys:
        if self._keys is None:
            self._keys = _ObjectKeys(self.text, self.parsed()[0])
        return self._keys

    def _defined_global(self, offset: int) -> list[tuple[str, int]]:
        """``[(stage, from)]`` when the value at ``offset`` is given to a global the call around
        it defines by name: `Object.defineProperty(globalThis, "stage", { value: x })`,
        `Reflect.set(globalThis, "stage", x)`."""
        text = self.text
        low = max(0, offset - 300)
        window = text[low:offset]  # the call is read only here: test its words here too
        if "defineProperty" not in window and "Reflect" not in window and (
            "__define" not in window
        ):
            return []
        if "__define" in window:
            calls = sorted(
                chain(
                    _JS_DEFINE_GLOBAL.finditer(text, low, offset),
                    _JS_DEFINE_GETTER.finditer(text, low, offset),
                ),
                key=lambda m: m.start(),
            )
        else:
            calls = list(_JS_DEFINE_GLOBAL.finditer(text, low, offset))
        if not calls:
            return []
        call = calls[-1]
        if _balanced_end(text, text.index("(", call.start()) + 1) <= offset:
            return []
        if not self._object_keys().names_global(call.start(1), call.end(1)):
            return []
        name = call.group(3)
        if name is None:
            # The name held in a constant the file gives no other value.
            held = re.search(_JS_NAME_CONSTANT.format(re.escape(call.group(4))), text)
            if held is None or _writes(text, call.group(4)) > 1:
                return []
            name = held.group(2)
        return [(name, offset)]

    def _pattern_targets(self, offset: int) -> list[tuple[str, int]]:
        """The names an assignment to a pattern or a member gives the value at ``offset`` to."""
        if self._patterns is None:
            self._patterns = _js_targets(self.text, _JS_PATTERN_END)
            self._pattern_ends = [m.end() for m in self._patterns]
        k = bisect.bisect_right(self._pattern_ends, offset) - 1
        if k < 0:
            return []
        assignment = self._patterns[k]
        end = _balanced_end(self.text, assignment.end(), statement=True)
        if offset >= end:
            return []
        view, regexes = self.parsed()
        names = _target_names(
            self.text, assignment.start(), assignment.end(), end, offset, view, regexes
        )
        return [(name, end) for name in names]

    def _caught(self, offset: int) -> list[tuple[str, int]]:
        """``[(e, from)]`` when the value at ``offset`` is thrown (`throw value`) and a `catch (e)`
        after it takes it."""
        thrown = self.text.rfind("throw", max(0, offset - 200), offset)
        if thrown < 0 or not _starts_a_word(self.text, thrown, "_$") or not _JS_THROW.match(
            self.text, thrown
        ):
            return []
        if _balanced_end(self.text, thrown + len("throw"), statement=True) <= offset:
            return []
        caught = _JS_CATCH.search(self.text, offset, offset + _FLOW_REACH)
        return [] if caught is None else [(caught.group(1), caught.end())]

    def _statement_end(self, assignment: re.Match[str] | _JsTarget) -> int:
        at = assignment.start()
        if at not in self.statement_ends:
            self.statement_ends[at] = _balanced_end(self.text, assignment.end(), statement=True)
        return self.statement_ends[at]

    def _function_at(self, offset: int) -> tuple[str, int, int] | None:
        """The named function whose body holds ``offset``: its name and parameter list span."""
        k = bisect.bisect_right(self.function_starts, offset) - 1
        if k >= 0 and self.comment_at is not None and self.comment_at(self.function_starts[k]):
            self.functions = [m for m in self.functions if not self.comment_at(m.start())]
            self.function_starts = [m.start() for m in self.functions]
            k = bisect.bisect_right(self.function_starts, offset) - 1
        if k < 0:
            return None
        head = self.functions[k]
        close = _balanced_end(self.text, head.end())
        body = _JS_FUNCTION_BODY.match(self.text, close + 1)
        if body is None:
            return None
        if body.group(2):
            start, end = body.end(2), _balanced_end(self.text, body.end(2))
        elif body.group(1):
            start, end = body.end(), _balanced_end(self.text, body.end(), statement=True)
        else:
            return None
        if not start <= offset < end:
            return None
        return head.group(1) or head.group(2), head.end(), close

    def _holder(self, offset: int) -> tuple[str, int] | None:
        """The name the value at ``offset`` lands in, and the offset it holds it from."""
        assignment = self._assignment_before(offset)
        if assignment is not None and assignment.end() <= offset:
            end = self._statement_end(assignment)
            if offset < end:
                return assignment.group(1), end
        # `function decode(s) { return atob(s); }`: the function's name now yields decoded text.
        returned = self.text.rfind("return", max(0, offset - 200), offset)
        if returned >= 0 and ";" not in self.text[returned:offset]:
            function = self._function_at(offset)
            if function is not None:
                return function[0], -1
        return None

    def follow(self) -> None:
        """Fill ``names`` from every decode, then from every use of a name that holds one."""
        self._follow_uses([(start, (start, end)) for start, end in self.decodes])

    def _follow_uses(self, queue: list[tuple[int, tuple[int, int]]]) -> None:
        while queue and len(self.names) < _MAX_FLOW_NAMES:
            offset, origin = queue.pop()
            held = self._holder(offset)
            if held is None:
                continue
            name, since = held
            declared = self._declaration(offset) if self.code_view is not None else None
            strict = self.regex_spans is not None and self.code_view is not None
            if strict:
                self._steps -= 1
                if self._steps < 0:
                    return
            if name in self.names:
                # The name is given the value again in a declaration of its own (another
                # function's `var s`): kept, so a read in that scope still counts.
                again = self.again.setdefault(name, [])
                entry = (since, origin, declared)
                if not strict:
                    if declared is not None and len(again) < _MAX_NAME_USES:
                        again.append(entry)
                elif len(again) < _MAX_NAME_USES and entry not in again and entry != (
                    *self.names[name], self.declared.get(name)
                ):
                    # The first holder's reads stop at the end of its scope: this one's reads
                    # (and an assignment's with no declaration, read from here on) are followed.
                    again.append(entry)
                    queue.extend(
                        (use, origin) for use in self._uses(name, since)
                        if not self._out_of_scope(declared, use)
                    )
                continue
            self.names[name] = (since, origin)
            if declared is not None:
                self.declared[name] = declared
            queue.extend(
                (use, origin) for use in self._uses(name, since)
                if not (strict and self._out_of_scope(declared, use))
            )

    def _declaration(self, offset: int) -> tuple[str, int] | None:
        """``(var | let | const, offset)`` when the value at ``offset`` lands in a name by that
        name's own declaration (`var s = ...`); None for an assignment to a name declared
        elsewhere, a later name of a declaration list, or a function's result."""
        assignment = self._assignment_before(offset)
        if assignment is None:
            return None
        if not assignment.end() <= offset < self._statement_end(assignment):
            return None
        at = assignment.start()
        kind = _JS_DECLARED_AS.search(self.text, max(0, at - 8), at)
        return (kind.group(1), at) if kind is not None else None

    def _uses(self, name: str, since: int) -> list[int]:
        """Where ``name`` is read after ``since`` (within ``reach`` of it, when there is one)."""
        text = self.text
        stop = len(text)
        if self.reach is not None and since >= 0:
            stop = min(stop, since + self.reach)
        # Without a reach the reads were counted from the start of the file; strict scopes read
        # the ones nearest after ``since``, which its scope holds.
        nearest = self.reach is not None or self.regex_spans is not None
        uses = re.compile(rf"(?<![\w$.]){re.escape(name)}(?![\w$])").finditer(
            text, max(since, 0) if nearest else 0, stop
        )
        return [
            use.start() for use in islice(uses, _MAX_NAME_USES)
            if use.start() > since and not self._redeclared(name, since, use.start())
            and not (self.not_code is not None and self.not_code(use.start()))
        ]

    def _redeclared(self, name: str, since: int, use: int) -> bool:
        """True if the ``name`` read at ``use`` is another variable than the one given the value
        at ``since`` (a function's name, held from -1, is not looked at)."""
        return (
            self.shadows is not None and since >= 0
            and self.shadows.redeclared(name, since, use)
        )

    def hold(self, name: str, since: int, origin: tuple[int, int]) -> None:
        """Record that ``name`` holds the value of ``origin`` from ``since`` on (a binding the
        assignment pattern does not read, such as a destructuring one), and follow its uses."""
        if name in self.names or len(self.names) >= _MAX_FLOW_NAMES:
            return
        self.names[name] = (since, origin)
        self._follow_uses([(use, origin) for use in self._uses(name, since)])

    def _in_reach(self, since: int, origin: tuple[int, int], before: int) -> bool:
        return self.reach is None or before - (since if since >= 0 else origin[0]) <= self.reach

    def decode_in(
        self, start: int, end: int, skipped: Sequence[tuple[int, int]] = ()
    ) -> tuple[int, int] | None:
        """The first decode written in ``text[start:end]`` outside the ``skipped`` spans."""
        k = bisect.bisect_left(self.decode_starts, start)
        while k < len(self.decodes) and self.decode_starts[k] < end:
            at = self.decode_starts[k]
            if not any(s <= at < e for s, e in skipped):
                return self.decodes[k]
            k += 1
        return None

    def decoded_in(
        self, start: int, end: int, before: int, *, executed: bool = False,
        delay: int | None = None,
    ) -> tuple[int, int] | None:
        """The decode behind a value read in ``text[start:end]`` by code at offset ``before``.
        With ``executed`` (the arguments of a code sink), the parts whose value is not what the
        sink runs are not read (see ``_executed_view``)."""
        if executed:
            code, skipped = _executed_view(
                self.text, start, end, delay, self.parsed()[0]
            )
        else:
            code, skipped = self.text[start:end], []
        inline = self.decode_in(start, end, skipped)
        if inline is not None:
            return inline
        return self.held_by(_expression_names(code), before)

    def held_by(self, read: set[str], before: int) -> tuple[int, int] | None:
        """The decode one of the names ``read`` by code at ``before`` holds there (see
        ``names``), if any."""
        # `globalThis.stage` reads the global variable `stage`.
        read = read | {g.group(1) for name in read if (g := _JS_GLOBAL_PROPERTY.fullmatch(name))}
        for name in read:
            found = self.names.get(name)
            if found is None:
                continue
            holds = [(*found, self.declared.get(name)), *self.again.get(name, ())]
            for since, origin, declared in holds:
                if (
                    since < before and self._in_reach(since, origin, before)
                    and not self._out_of_scope(declared, before)
                    and not self._redeclared(name, since, before)
                ):
                    return origin
        return None

    def _out_of_scope(self, declared: tuple[str, int] | None, before: int) -> bool:
        """True if a name got the value in its own declaration (`var s = ...`, `const s = ...`)
        and the scope of that declaration has closed before ``before``: the function body for
        `var`, the block for `let` and `const`. The name read there is another variable.

        Read on the blanked view, so a bracket in a string does not count. Whatever cannot be
        told within the bounds (no enclosing function found, a body too long) stays in scope.
        """
        if declared is None or self.code_view is None:
            return False
        if self._code is None:
            self._code = self.code_view()
        code = self._code
        if self.regex_spans is not None:
            if declared not in self._scope_close:
                self._scope_close[declared] = self._strict_scope_close(code, declared)
            close = self._scope_close[declared]
            return close is not None and close < before
        kind, at = declared
        for _ in range(_MAX_SCOPE_LEVELS):
            opener = _enclosing_opener(code, at)
            if opener < 0:
                return False
            at = opener
            if code[opener] != "{" or (kind == "var" and not _opens_function_body(code, opener)):
                continue
            return _closes_before(code, opener, before)
        return False

    def _strict_scope_close(self, code: str, declared: tuple[str, int]) -> int | None:
        """Where the scope of ``declared`` closes when both readers pair it alike, else None (the
        name stays in scope to the end of the file)."""
        if self.regex_spans is None or len(code) != len(self.text):
            return None
        kind, at = declared
        for _ in range(_MAX_SCOPE_LEVELS):
            opener = _enclosing_opener(code, at)
            if opener < 0:
                return None
            at = opener
            if code[opener] != "{" or (kind == "var" and not _opens_function_body(code, opener)):
                continue
            if self._regexes is None:
                regexes = self.regex_spans()
                self._regexes = (regexes, [start for start, _ in regexes])
            close, alike = _paired_close(
                self.text, code, self._regexes[0], self._regexes[1], opener, _SCOPE_REACH
            )
            return close if alike else None
        return None

    def reaches_launch(
        self, launch: int, args: int, close: int | None = None, *, executed: bool = False,
        delay: int | None = None,
    ) -> tuple[int, int] | None:
        """The decode whose value is in the arguments of this launch (they start at ``args`` and
        end at ``close``, by default the call's closing bracket), directly or through a parameter
        of the function around it: `function run(code) { spawn(..., code) }` called as
        `run(atob(blob))`."""
        text = self.text
        if close is None:
            close = _balanced_end(text, args)
        found = self.decoded_in(args, close, launch, executed=executed, delay=delay)
        if found is not None:
            return found
        function = self._function_at(launch)
        if function is None:
            return None
        name, params, params_close = function
        read = (
            _executed_view(text, args, close, delay, self.parsed()[0])[0]
            if executed
            else text[args:close]
        )
        if not _expression_names(text[params:params_close]) & _expression_names(read):
            return None
        for call in islice(_calls_to(text, name), _MAX_NAME_USES):
            if call.end() != params:  # the declaration itself
                found = self.decoded_in(
                    call.end(), _balanced_end(text, call.end()), call.start(), executed=executed
                )
                if found is not None:
                    return found
        return None

    def runs_written_file(self) -> tuple[tuple[int, int], tuple[int, int]] | None:
        """A decoded value written to a file that is run later: the decode, then the launch."""
        text = self.text
        written: dict[str, tuple[int, tuple[int, int]]] = {}
        for call in _JS_WRITE_FILE.finditer(text):
            close = _balanced_end(text, call.end())
            if _JS_DECLARED_BODY.match(text, close + 1) or _JS_FUNCTION_WORD.search(
                text, max(0, call.start() - 40), call.start()
            ):
                continue
            target, comma, _ = text[call.end() : close].partition(",")
            content = call.end() + len(target) + len(comma)
            origin = self.decoded_in(content, close, call.start()) if comma else None
            if origin is not None:
                written[target.strip().strip("'\"`")] = (call.start(), origin)
        launches = [(m, False) for m in _JS_LAUNCH.finditer(text)] if written else []
        launches += [(m, True) for m in _JS_LOAD.finditer(text)] if written else []
        for launch, loads in sorted(launches, key=lambda pair: pair[0].start()):
            args = text[launch.end() : _balanced_end(text, launch.end())]
            for path, (at, origin) in written.items():
                run = _JS_RUN_FILE_PREFIX + re.escape(path) + r"(?![\w$.])"
                if loads:
                    run = r"\s*['\"`]?" + re.escape(path) + r"(?![\w$.])"
                if launch.start() > at and re.match(run, args):
                    if self._unpacks_shipped_program(origin, args, path):
                        continue
                    if self._unpacks_downloaded_program(origin, args, path):
                        continue
                    return origin, (launch.start(), launch.end())
        return None

    def _unpacks_shipped_program(self, origin: tuple[int, int], args: str, path: str) -> bool:
        """True if the decode decompresses a file the package ships (`brotliDecompressSync(
        fs.readFileSync(...))`) and the written file is then run as the program itself.

        A launcher unpacking its own compressed native binary hides nothing a binary shipped
        uncompressed would not, and this rule does not read binaries either way. A blob embedded in
        the source, a base64 or hex decode, or a decompressed file handed to an interpreter (a
        script that would otherwise be read in the clear) still counts.
        """
        decoder = self.text[origin[0] : origin[1]]
        if not _JS_DECOMPRESS.match(decoder):
            return False
        if not _JS_READ_FILE_ARG.match(self.text, origin[1]):
            return False
        return re.match(rf"[\s\"'`,\[+]*{re.escape(path)}(?![\w$.])", args) is not None

    def _unpacks_downloaded_program(self, origin: tuple[int, int], args: str, path: str) -> bool:
        """True if the decode decompresses the body of a download the file makes right there
        (`gunzipSync(binary)` with `binary` bound to a `fetch` response's bytes) and the written
        file is then run as the program itself.

        An installer that fetches its native binary as a `.gz` release asset hides nothing a
        binary fetched uncompressed would not: the bytes are not in the package either way, and
        this rule is about a payload the package carries in disguise. Only a name bound once,
        straight to a response body, counts (see ``_download_body_names``): a blob written in the
        source, a base64 or hex decode, a value chosen between a download and something else, or
        a decompressed file handed to an interpreter still counts.
        """
        if not _JS_DECOMPRESS.match(self.text, origin[0], origin[1]):
            return False
        close = _balanced_end(self.text, origin[1])
        source = self.text[origin[1] : close].partition(",")[0].strip()
        if not _JS_BARE_NAME.fullmatch(source) or source in self.names:
            return False
        if source not in _download_body_names(self.text):
            return False
        return re.match(rf"[\s\"'`,\[+]*{re.escape(path)}(?![\w$.])", args) is not None


# The bytes of a `fetch` response, taken whole: nothing else is in the expression.
_JS_IDENT = r"[A-Za-z_$][\w$]{0,60}"
_JS_RESPONSE = re.compile(rf"\b(?:const|let|var)\s+({_JS_IDENT})\s*=\s*await\s+fetch\s*\(")
_JS_RESPONSE_BODY = (
    rf"(?:Buffer\.from\(\s*await\s+(?P<a>{_JS_IDENT})\.arrayBuffer\(\)\s*\)"
    rf"|new\s+Uint8Array\(\s*await\s+(?P<b>{_JS_IDENT})\.arrayBuffer\(\)\s*\)"
    rf"|await\s+(?P<c>{_JS_IDENT})\.arrayBuffer\(\))"
)
_JS_BODY_BINDING = re.compile(
    rf"\b(?:const|let|var)\s+({_JS_IDENT})\s*=\s*{_JS_RESPONSE_BODY}\s*;"
)
_JS_BODY_RETURN = re.compile(rf"\breturn\s+{_JS_RESPONSE_BODY}\s*;")
_JS_ANY_RETURN = re.compile(r"\breturn\b")
_JS_NAMED_FUNCTION = re.compile(rf"\bfunction\s+({_JS_IDENT})\s*\(")
_JS_AWAITED_CALL = re.compile(
    rf"\b(?:const|let|var)\s+({_JS_IDENT})\s*=\s*await\s+({_JS_IDENT})\s*\("
)
_JS_AWAITED_ALL = re.compile(
    rf"\b(?:const|let|var)\s*\[\s*({_JS_IDENT}(?:\s*,\s*{_JS_IDENT}){{0,7}})\s*\]\s*=\s*"
    r"await\s+Promise\.all\(\s*\["
)
_JS_CALL_HEAD = re.compile(rf"\s*({_JS_IDENT})\s*\(")
_MAX_DOWNLOADERS = 16


def _response_of(m: re.Match[str]) -> str:
    return m.group("a") or m.group("b") or m.group("c")


def _download_body_names(text: str) -> frozenset[str]:
    """The names of a JavaScript file bound, once, to the whole body of a ``fetch`` response:
    directly (``const b = Buffer.from(await r.arrayBuffer())`` with ``const r = await fetch(``),
    or as the awaited result of a function of the file whose every ``return`` is such a body
    (alone, or with its siblings in ``const [a, b] = await Promise.all([get(x), get(y)])``)."""
    responses = {m.group(1) for m in islice(_JS_RESPONSE.finditer(text), _MAX_NAME_USES)}
    if not responses:
        return frozenset()
    names = {
        m.group(1) for m in islice(_JS_BODY_BINDING.finditer(text), _MAX_NAME_USES)
        if _response_of(m) in responses
    }
    downloaders: set[str] = set()
    for head in islice(_JS_NAMED_FUNCTION.finditer(text), _MAX_CODE_TRIES):
        if len(downloaders) >= _MAX_DOWNLOADERS:
            break
        body = _JS_FUNCTION_BODY.match(text, _balanced_end(text, head.end()) + 1)
        if body is None or not body.group(2):
            continue
        start, end = body.end(2), _balanced_end(text, body.end(2))
        returns = [m.start() for m in _JS_ANY_RETURN.finditer(text, start, end)]
        bodies = {
            m.start() for m in _JS_BODY_RETURN.finditer(text, start, end)
            if _response_of(m) in responses
        }
        if returns and set(returns) == bodies:
            downloaders.add(head.group(1))
    if downloaders:
        for m in islice(_JS_AWAITED_CALL.finditer(text), _MAX_NAME_USES):
            if m.group(2) in downloaders:
                names.add(m.group(1))
        for m in islice(_JS_AWAITED_ALL.finditer(text), _MAX_NAME_USES):
            close = _balanced_end(text, m.end())
            at, calls = m.end(), 0
            while at < close:
                call = _JS_CALL_HEAD.match(text, at)
                if call is None or call.group(1) not in downloaders:
                    calls = -1
                    break
                calls += 1
                at = _balanced_end(text, call.end()) + 1
                while at < close and text[at] in ", \t\r\n":
                    at += 1
            bound = _JS_BARE_NAME.findall(m.group(1))
            if calls == len(bound):
                names.update(bound)
    return frozenset(name for name in names if _written_once(text, name))


def _written_once(text: str, name: str) -> bool:
    """True if ``name`` is given a value at one place only: one assignment (plain or compound),
    or one destructuring pattern that lists it."""
    return _writes(text, name) == 1


def _js_code_at(f: IndexedFile, at: int) -> bool:
    """True if ``at`` in ``f`` (or a view that keeps its offsets) is code: not in a comment,
    not in a string other than a JS template literal. A template's `${...}` values are code;
    where one ends is not read by hand, so its text counts too (``IndexedFile.in_js_template``)."""
    return not (
        f.in_comment(at) or f.in_c_comment(at) or f.in_string(at)
        or (f.in_c_string(at) and not f.in_js_template(at))
    )


def _file_scope_code_at(f: IndexedFile, at: int) -> bool:
    """True if a write or a declaration at ``at`` counts against a name being one variable. A
    second write that drops a sink name is what an attacker would plant, so it counts only where
    it is code beyond doubt: code as the lexer reads it (not in a comment, a string, any part of
    a template literal or a regex literal) and not on a line where a regex, a template, a
    comment or a string the lexer misread could hide it (``_unclear_lines``)."""
    if f.in_comment(at) or f.in_c_comment(at) or f.in_string(at) or f.in_c_string(at):
        return False
    return not (f.in_js_regex(at) or _offset_in_spans(_unclear_lines(f), at))


# What makes a line unclear to the lexer: a `/` (a comment, a regex literal or a division), a
# backtick, an HTML-like comment opener.
_JS_UNCLEAR_MARK = re.compile(r"[/`]|<!--|--!?>")
# A line that ends in a backslash: a string may run on to the next one.
_JS_CONTINUED_LINE = re.compile(r"\\\r?\n")


def _unclear_lines(f: IndexedFile) -> list[tuple[int, int]]:
    """The spans of ``f``'s lines no redeclaration counts on, read once per file, each kind in
    one pass: a line with one of ``_JS_UNCLEAR_MARK`` in it, a hashbang first line, the line
    after one that ends in a backslash, the lines from a `/*` to its `*/` found in the text
    (ignoring the lexer, which a misread regex can make skip the `/*`), and the lines from a
    template literal the lexer ended with a `${` still open (a nested template) to the next
    backtick. When the lexer left a backtick, a `/*` or a quote open at the end of the file it
    misread something before, and every line is unclear."""
    spans = f.scanner_cache.get("obfuscation.unclear_lines")
    if spans is not None:
        return spans
    text, lines = f.text, f.line_bounds
    if f.c_unclosed_openers():
        spans = [(0, len(text))]
    else:
        spans, pos = [], 0
        if text.lstrip("\ufeff").startswith("#!"):
            spans.append(lines(0, 0))
            pos = spans[-1][1]
        while (m := _JS_UNCLEAR_MARK.search(text, pos)) is not None:
            spans.append(lines(m.start(), m.end()))
            pos = spans[-1][1]
        spans += [lines(m.end(), m.end()) for m in _JS_CONTINUED_LINE.finditer(text)]
        pos = 0
        while (opened := text.find("/*", pos)) >= 0:
            closed = text.find("*/", opened + 2)
            pos = len(text) if closed < 0 else closed + 2
            spans.append(lines(opened, pos))
        for start, end in f.c_string_spans():
            if text[start] != "`":
                continue
            value = text.rfind("${", start, end)
            if value >= 0 and text.find("}", value, end) < 0:
                tick = text.find("`", end)
                spans.append(lines(end - 1, len(text) if tick < 0 else tick))
    f.scanner_cache["obfuscation.unclear_lines"] = spans
    return spans


def _after_open_value(text: str, at: int) -> bool:
    """True if a `${` opens within 200 characters before ``at`` with no `}` between."""
    opened = text.rfind("${", max(0, at - 200), at)
    return opened >= 0 and "}" not in text[opened:at]


_JS_LONE_NAME = re.compile(r"[A-Za-z_$][\w$]{0,40}")


def _decode_in_code(f: IndexedFile, text: str, m: re.Match[str]) -> bool:
    """True if the decode call ``m`` (of ``_JS_DECODE_SOURCE``) is code, not in a comment or a
    string, and a `Buffer.from` there names a decoding encoding. A decode in what the lexer took
    for a plain string still counts when a `${` opens within 200 characters before it with no
    `}` between (``_after_open_value``, the earlier reading): a regex or a division the lexer
    misread can open a quote over a real decode (`{} / 2 + "/${"; s = atob(x)`)."""
    at = m.start()
    if not _js_code_at(f, at) and not (
        f.in_c_string(at) and not (f.in_comment(at) or f.in_c_comment(at) or f.in_string(at))
        and _after_open_value(text, at)
    ):
        return False
    if m.group().startswith("Buffer"):
        args = text[m.end() : _balanced_end(text, m.end())]
        return _JS_DECODE_ENCODING.search(args) is not None
    if m.group().startswith("String.fromCharCode"):
        # One code point from a lone name (`String.fromCharCode(c)`) is the escape handling of a
        # parser or lexer, not a decoded blob: a blob arrives as a spread, an apply, a map, or
        # an expression over the code (`c ^ key`).
        args = text[m.end() : _balanced_end(text, m.end())]
        return _JS_LONE_NAME.fullmatch(args.strip()) is None
    return True


def _decode_sources(text: str) -> list[re.Pattern[str]]:
    """The patterns of the decode calls ``text`` may hold, apart from calls of an atob alias:
    the decoders by name, and atob reached another way when the file names it so."""
    sources = [_JS_DECODE_SOURCE]
    if "atob" in text and (
        any(f"{q}atob{q}" in text for q in "'\"`") or _JS_ATOB_ARGUMENT.search(text)
    ):
        sources.append(_JS_ATOB_OTHER_SOURCE)
    return sources


def _js_decodes(f: IndexedFile, text: str | None = None) -> list[tuple[int, int]]:
    """The spans of the decode calls in ``f`` that are code, read in ``text`` (by default the
    file's own; any view given keeps the file's offsets)."""
    if text is None:
        text = f.text
    sources = _decode_sources(text)
    # Only decodes in code count toward the cap: calls written in comments or strings in front
    # of the real one do not use it up.
    matches = [
        m for pattern in sources
        for m in islice(
            (m for m in pattern.finditer(text) if _decode_in_code(f, text, m)), _MAX_CODE_TRIES
        )
    ]
    if len(sources) > 1:
        matches.sort(key=lambda m: m.start())
    decodes = [(m.start(), m.end()) for m in matches[:_MAX_CODE_TRIES]]
    if "atob" in text:
        decodes = sorted(decodes + _alias_calls(f, text)[2])
    return decodes


def _alias_calls(
    f: IndexedFile, text: str
) -> tuple[list[str], re.Pattern[str] | None, list[tuple[int, int]], bool]:
    """The calls in ``text`` through a name bound to atob, which decode as surely (`const d =
    atob; d(blob)`): the aliases, the pattern of a call of one, and the spans of the calls in
    code, one pass for every alias (led by their names). Each alias gives its first 64 calls;
    a call that is a statement of its own (`d("QQ==");`), whose value nothing reads, is not
    one of them. Last, whether every call was kept. Read once per text of the file."""
    cache = f.scanner_cache.setdefault("obfuscation.alias_calls", {})
    cached = cache.get(id(text))
    if cached is not None and cached[0] is text:
        return cached[1]
    decodes: list[tuple[int, int]] = []
    complete = True
    aliases = _decoder_aliases(f, text)
    calls = re.compile(rf"({_names(sorted(aliases))})\s*\(") if aliases else None
    if calls is not None:
        uses: dict[str, int] = {}
        for call in calls.finditer(text):
            name, at = call.group(1), call.start()
            if not _starts_a_word(text, at, "_$.") or not _js_code_at(f, at):
                continue
            if _discarded_call(f, text, at, call.end()):
                continue
            if uses.get(name, 0) >= _MAX_NAME_USES:
                complete = False
                continue
            uses[name] = uses.get(name, 0) + 1
            decodes.append((at, call.end()))
    result = (aliases, calls, decodes, complete)
    cache[id(text)] = (text, result)
    return result


def _discarded_call(f: IndexedFile, text: str, start: int, opened: int) -> bool:
    """True if the call at ``start`` (its `(` just before ``opened``) is a statement of its own
    whose value nothing reads: `d("QQ==");` after a `;`, a `{` or a `}`, with plain arguments
    (no bracket inside, 200 characters at most) and a `;` or a `}` after it. The marks are read
    on the code view, where comments, strings, templates and regex literals are blank: a comment
    between them is stepped over (`d("QQ=="); // step;` then the next call), one that ends in a
    `;` (`// run it;` above the call) proves nothing, and a call in a template or in what the
    lexer read as a regex literal is kept."""
    view = _code_view(f)
    if len(view) != len(text) or f.in_c_string(start) or f.in_js_regex(start):
        return False
    before, floor = start - 1, start - _FLOW_REACH
    while before >= 0 and view[before] in " \t\r\n":
        before -= 1
        if before < floor:
            return False  # a long blank stretch (a regex the lexer may have misread): keep it
    if before >= 0 and view[before] not in ";{}":
        return False
    close = view.find(")", opened, opened + 200)
    if close < 0 or any(c in view[opened:close] for c in "([{"):
        return False
    after = close + 1
    while after < len(view) and view[after] in " \t\r\n":
        after += 1
    return after == len(view) or view[after] in ";}"


# atob written as a value, and a name bound to it: `const d = atob`, `const d =
# window.atob.bind(window)`, `const d = globalThis["atob"]`, `const { atob: d } = globalThis`.
_JS_ATOB_REF = (
    r"(?:(?:globalThis|global|window|self)\s*(?:\.\s*atob|\[\s*(?:'atob'|\"atob\"|`atob`)\s*\])"
    r"|atob)(?![\w$])"
)
_JS_ATOB_BINDING = re.compile(
    r"=(?<![=!<>]=)\s*(\(\s*)?" + _JS_ATOB_REF
    + r"(?(1)\s*\))(?:\s*\.\s*bind\s*\([^()\n]{0,60}\))?" + _JS_BINDING_END
)
# `const { a, b: c } = source`: the keys and the names they are given, then the source.
_JS_DESTRUCTURE_BINDING = re.compile(
    r"(?:const|let|var)\s*\{([^{}]{1,300})\}\s*=\s*([A-Za-z_$][\w$]{0,60})\s*(?=[;\n\r])"
)
_JS_PATTERN_ITEM = re.compile(
    r"\s*(?:([A-Za-z_$][\w$]*)|(['\"`])([A-Za-z_$][\w$]*)\2)\s*(?::\s*([A-Za-z_$][\w$]*)\s*)?"
)
_JS_GLOBAL_WORDS = frozenset({"globalThis", "global", "window", "self"})


def _renamed_keys(body: str) -> list[tuple[str, str]]:
    """``(key, name)`` of each plain item of an object pattern's body: `a`, `a: b`, `"a": b`."""
    found = []
    for item in body.split(","):
        m = _JS_PATTERN_ITEM.fullmatch(item)
        if m is not None:
            key = m.group(1) or m.group(3)
            found.append((key, m.group(4) or key))
    return found


# What follows a name an assignment gives a value to: `= `, `+= `, `??= ` (not `==`, `=>`).
_JS_WRITE_AFTER = re.compile(r"\s*(?:\*\*|<<|>>>?|\?\?|&&|\|\||[-+*/%&|^])?=(?![=>])")
# What follows a name listed in a destructuring pattern, up to the pattern's `=`.
_JS_PATTERN_WRITE_AFTER = re.compile(r"[^\[\]{}=;]{0,200}?[\]}]\s*\)?\s*=(?![=>])")


def _writes(text: str, name: str, limit: int = 2) -> int:
    """How many places give ``name`` a value (see ``_written_once``), counted up to ``limit``:
    an assignment to the name (plain or compound), or a destructuring pattern that lists it
    (`[a, name] = ...`, `{ k: name } = ...`, the pattern's bracket within 200 characters).

    The name is found by its literal spelling and each place read around it: a regex led by a
    lookbehind or by the pattern's bracket is tried at every offset of a megabyte bundle."""
    escaped = re.escape(name)
    count = 0
    for m in re.finditer(rf"{escaped}(?<![\w$.]{escaped})(?![\w$])", text):
        if _JS_WRITE_AFTER.match(text, m.end()) is None:
            low = max(0, m.start() - 201)
            stop = max(text.rfind(ch, low, m.start()) for ch in "[]{}=;")
            if stop < 0 or text[stop] not in "[{":
                continue
            if _JS_PATTERN_WRITE_AFTER.match(text, m.end()) is None:
                continue
        count += 1
        if count >= limit:
            break
    return count


# Each pattern starts with its literal word, the word boundary checked after it: a leading
# lookbehind makes the regex engine try every offset of a megabyte bundle.
_JS_DECLARING = r"(?:const|let|var)(?<!\wconst)(?<!\wlet)(?<!\wvar)"


# An operator that gives the name in front of it a value (`=`, `+=`, `??=`; not `==`, `=>`), and
# a destructuring pattern given one (`[a, b] = ...`, `{ k: b } = ...`): each led by its literal,
# the names read back from it or out of the pattern.
_JS_WRITE_OPERATOR = re.compile(r"(?:\*\*|<<|>>>?|\?\?|&&|\|\||[-+*/%&|^])?=(?![=>])")
_JS_PATTERN_WRITE = re.compile(r"[\[{]([^\[\]{}=;]*)[\]}]\s*\)?\s*=(?![=>])")
_JS_PATTERN_NAME = re.compile(r"[A-Za-z_$][\w$]*")
_JS_DECLARED_NAME = re.compile(rf"({_JS_DECLARING})\s+([A-Za-z_$][\w$]*)(?![\w$])")


class _NameFacts:
    """What ``_one_variable`` reads about the names of one text, for all of them in three passes:
    where each is given a value (``_writes``: an assignment, plain or compound, or a
    destructuring pattern that lists it within 200 characters of its bracket), and where it is
    declared (`const` / `let` / `var`). Asked for a thousand names, the same answer as reading the
    text for each, without reading it a thousand times. Only places ``in_code`` holds count: a
    `var t = 0` in a comment or a string writes nothing (checked for the names asked about)."""

    def __init__(self, text: str, in_code: Callable[[int], bool] | None = None) -> None:
        self._in_code = in_code if in_code is not None else (lambda at: True)
        self._writes: dict[str, list[int]] = {}
        self._kinds: dict[str, list[tuple[str, int]]] = {}
        for m in _JS_WRITE_OPERATOR.finditer(text):
            k = m.start()
            while k > 0 and text[k - 1].isspace():
                k -= 1
            end = k
            while k > 0 and (text[k - 1].isalnum() or text[k - 1] in "_$"):
                k -= 1
            if k < end and (k == 0 or text[k - 1] != "."):
                self._writes.setdefault(text[k:end], []).append(k)
        for m in _JS_PATTERN_WRITE.finditer(text):
            bracket, close = m.start(), m.end(1)
            for name in _JS_PATTERN_NAME.finditer(text, m.start(1), close):
                if (
                    name.start() - bracket <= 201 and close - name.end() <= 200
                    and _starts_a_word(text, name.start(), "_$.")
                ):
                    self._writes.setdefault(name.group(), []).append(name.start())
        for m in _JS_DECLARED_NAME.finditer(text):
            self._kinds.setdefault(m.group(2), []).append((m.group(1), m.start()))

    def writes(self, name: str, limit: int = 2) -> int:
        """How many places in code give ``name`` a value, counted up to ``limit``."""
        count = 0
        for at in self._writes.get(name, ()):
            if self._in_code(at):
                count += 1
                if count >= limit:
                    break
        return count

    def kinds(self, name: str) -> list[str]:
        """The declaring words (`const` / `let` / `var`) of the declarations of ``name`` in
        code."""
        return [kind for kind, at in self._kinds.get(name, ()) if self._in_code(at)]


def _one_variable(facts: _NameFacts, name: str, binding: re.Pattern[str] | None = None) -> bool:
    """Whether ``name`` is one variable in the text ``facts`` were read from, so a name bound to a
    sink keeps it whatever else is assigned to it later (a dead `if (never) t = noop` turns
    nothing off): given a value in one place, declared once (`const` / `let` / `var`), or
    declared only with `let` / `const`, several times (up to ``_MAX_NAME_USES``), when
    ``binding`` (the assignment that made it a sink) is given. Not a name `var` declares more
    than once (many variables).

    Such a name stays a sink name everywhere in the file: another binding of it (a parameter, an
    inner `let`) is not told apart. Telling scopes apart cost more time than a file is given,
    and each way of reading them missed a shape an attacker could write. (A sink name a function
    declares for itself is not asked about here: ``_SinkNames._declared_body`` keeps it to that
    function's body where two readers of the brackets agree.)"""
    if facts.writes(name) <= 1:
        return True
    kinds = facts.kinds(name)
    if len(kinds) == 1:
        return True
    return binding is not None and 1 < len(kinds) <= _MAX_NAME_USES and "var" not in kinds


def _decoder_aliases(f: IndexedFile, text: str) -> list[str]:
    """The names ``text`` binds to atob that are one variable (``_one_variable``). Only a name
    the file calls is read: aliases it never calls (decoys bound in front of the one it uses)
    take up no place."""
    names = [
        name for m in _JS_ATOB_BINDING.finditer(text)
        if (name := _assigned_name(text, m.start())) is not None
    ]
    for m in _JS_DESTRUCTURE_BINDING.finditer(text):
        if m.group(2) in _JS_GLOBAL_WORDS and "atob" in m.group(1):
            names += [local for key, local in _renamed_keys(m.group(1)) if key == "atob"]
    candidates = set(names) - {"atob"}
    if not candidates:
        return []
    # One pass for all of them, led by the names (a trie when there are many).
    calls = re.compile(rf"({_names(sorted(candidates))})(?![\w$]){_JS_CALL_TAIL}")
    called = {m.group(1) for m in calls.finditer(text) if _starts_a_word(text, m.start(), "_$.")}
    if not called:
        return []
    # Every name is read (the facts answer each in one lookup): decoys bound and called in front
    # of the real alias, each `var` twice, take up no place.
    facts = _NameFacts(text, lambda at: _file_scope_code_at(f, at))
    return [
        name for name in dict.fromkeys(names)
        if name in called and _one_variable(facts, name, _JS_ATOB_BINDING)
    ]


# A bare interpreter started with no script and no inline-code flag reads its program from stdin:
# `const child = spawn(process.execPath, [], { stdio: "pipe" })`, then `child.stdin.write(code)`.
_JS_BARE_SPAWN = re.compile(
    r"(?:const|let|var)\s+([A-Za-z_$][\w$]{0,60})\s*=\s*(?:[\w$]{1,40}\.)?spawn\s*\(\s*"
    + _JS_INTERPRETER + r"\s*(?:,\s*\[\s*\]\s*)?(?:,\s*\{[^;]{0,200}?\}\s*)?\)"
)
# The synchronous form hands the program over as an option: `spawnSync(process.execPath, [],
# { input: code })`.
_JS_BARE_SPAWN_INPUT = re.compile(
    r"\bspawnSync\s*\(\s*" + _JS_INTERPRETER
    + r"\s*(?:,\s*\[\s*\]\s*)?,\s*\{[^;]{0,200}?\binput\s*:"
)


def _stdin_program_sinks(f: IndexedFile) -> list[tuple[int, int, int]]:
    """The places a file feeds a bare interpreter its program: (start, end, offset of the
    arguments) of each `child.stdin.write(` / `.end(` on a child started as above, and of each
    `spawnSync` with an `input` option."""
    sinks = [(m.start(), m.end(), m.end()) for m in _matches_in_code(f, _JS_BARE_SPAWN_INPUT)]
    for spawned in _matches_in_code(f, _JS_BARE_SPAWN):
        feed = re.compile(rf"(?<![\w$.]){re.escape(spawned.group(1))}\.stdin\.(?:write|end)\s*\(")
        sinks += [
            (m.start(), m.end(), m.end()) for m in islice(feed.finditer(f.text, spawned.end()), 8)
        ]
    return sinks


def _decoded_reaches_spawn(f: IndexedFile) -> tuple[tuple[int, int], tuple[int, int]] | None:
    """The decode and the launch of one file when the decoded value gets there, decode first: in
    the launch's own arguments, through variables assigned from the decode, through a function that
    returns it or takes it as an argument, or through a file it was written to."""
    decodes = _js_decodes(f)
    if not decodes:
        return None
    sinks = list(_matches_in_code(f, _JS_SPAWN_EVAL))
    interpreters = [m.group(1) for m in _JS_INTERPRETER_BINDING.finditer(f.text)]
    if interpreters:
        once = assigned_once(f.text, f.suffix)
        interpreters = [n for n in interpreters if n in once]
    if interpreters:
        through_name = re.compile(
            r"\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(\s*"
            rf"(?:{_names(interpreters)})(?![\w$.\[])[^;]{{0,200}}?{_JS_INLINE_CODE_FLAG}"
        )
        # Not _matches_in_code: it keeps its patterns, and this one holds the file's own names.
        sinks += _only_code(f, through_name.finditer(f.text))
    # Most bundles that decode something launch nothing: they stop here, before any flow is built.
    stdin_sinks = _stdin_program_sinks(f)
    if not sinks and not stdin_sinks and "writeFile" not in f.text:
        return None
    # A name declared in a function is that function's own (strict scopes): a minified bundle
    # gives its `t` to a hundred of them, and a schema validator's `let t = atob(e)` is not the
    # `t` a file writer far on takes. Markup (no bracket view) reads names file-wide as before.
    brackets = _bracket_view(f)
    if brackets is None:
        flow = _DecodeFlow(f.text, decodes, comment_at=f.in_c_comment)
    else:
        flow = _DecodeFlow(
            f.text, decodes, code_view=lambda: brackets[0], regex_spans=lambda: brackets[1],
            comment_at=f.in_c_comment,
        )
    flow.follow()
    for sink in sinks:
        origin = flow.reaches_launch(sink.start(), f.text.index("(", sink.start()) + 1)
        if origin is not None:
            return origin, (sink.start(), sink.end())
    for start, end, args in stdin_sinks:
        origin = flow.decoded_in(args, _balanced_end(f.text, args), start)
        if origin is not None:
            return origin, (start, end)
    return flow.runs_written_file()


_JS_BARE_NAME = re.compile(r"[A-Za-z_$][\w$]{0,60}")
# Anything that could put decrypted bytes on disk for a later read to pick up.
_JS_WRITES_FILE = re.compile(
    r"(?:write|append|copyFile|rename|createWriteStream)\w{0,40}\s{0,20}\("
)


def _runs_file_as_read(f: IndexedFile, sink: re.Match[str]) -> bool:
    """True if the code this sink runs is a name bound once, to a file read from disk right
    there (`const source = fs.readFileSync(p, 'utf8'); vm.runInNewContext(source, sandbox)`), in a
    file that writes nothing: a test harness loading a script of the package into a sandbox. What
    runs is on disk in the clear, so a decryption nearby is not what hides it. A decrypted value
    that gets to the sink (into its context or its code) is still found by the name flow."""
    text = f.text
    args = text[sink.end() : _balanced_end(text, sink.end())]
    code = args.partition(",")[0].strip()
    if "Function" in sink.group() and code != args.strip():
        return False  # `new Function(a, b, body)`: the code is the last argument
    if not _JS_BARE_NAME.fullmatch(code) or code not in assigned_once(text, f.suffix):
        return False
    bound = re.search(rf"\b(?:const|let|var)\s+{re.escape(code)}\s*=", text)
    if bound is None or not _JS_READ_FILE_ARG.match(text, bound.end()):
        return False
    return not _JS_WRITES_FILE.search(text)


def _decrypted_reaches_sink(f: IndexedFile) -> tuple[tuple[int, int], tuple[int, int]] | None:
    """The decryption and the dynamic-code sink of one file when they belong together.

    Python files are read as a pair, as they are not bundled. In JavaScript the decrypted value
    must get to the sink, or the two must sit within ``_FLOW_REACH`` of each other: that keeps a
    loader whose value leaves through a stream callback, which the name flow does not follow.
    """
    decrypts = [m.span() for m in _matches_in_code(f, _DECRYPT_CONSTRUCT)]
    rsa = (
        [m.span() for m in _matches_in_code(f, _RSA_DECRYPT_CONSTRUCT)]
        if f.suffix not in _PY_SUFFIXES else []
    )
    sinks = list(_matches_in_code(f, _EXEC_SINK)) if decrypts or rsa else []
    if decrypts and f.suffix in _PY_SUFFIXES:
        sinks += _matches_in_code(f, _PY_EXEC_SINK)
    if not sinks:
        return None
    if f.suffix in _PY_SUFFIXES:
        return decrypts[0], sinks[0].span()
    for sink in sinks:
        if _runs_file_as_read(f, sink):
            continue
        for decrypt in decrypts:
            if abs(sink.start() - decrypt[0]) < _FLOW_REACH:
                return decrypt, sink.span()
    flow = _DecodeFlow(f.text, decrypts + rsa, comment_at=f.in_c_comment)
    flow.follow()
    for sink in sinks:
        origin = flow.reaches_launch(sink.start(), sink.end())
        if origin is not None:
            return origin, sink.span()
    return None


_BASE64_BLOB =re.compile(r"[A-Za-z0-9+/]{160,}={0,2}")
_HEX_ESCAPES = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){10,}")
_MINIFIED_LINE_CHARS = 2000

# Build artifacts where a single very long line is the *expected* format, not an
# obfuscation signal: source maps (single-line JSON), pre-minified bundles, TypeScript
# declaration files, and lockfiles. Other rules still scan these files normally — only
# the minified-line note skips them.
_EXPECTED_LONG_LINE_SUFFIXES = (
    ".map", ".min.js", ".min.mjs", ".min.cjs", ".min.css",
    ".d.ts", ".d.mts", ".d.cts",
)
_EXPECTED_LONG_LINE_NAMES = {"package-lock.json"}
_MINIFIED_EXAMPLES_SHOWN = 8


def _is_expected_long_line_file(relpath: str) -> bool:
    name = relpath.rsplit("/", 1)[-1].lower()
    return name in _EXPECTED_LONG_LINE_NAMES or name.endswith(_EXPECTED_LONG_LINE_SUFFIXES)


class ObfuscationScanner(Scanner):
    name = "obfuscation"
    rules = [
        RuleSpec(
            id="ST-OBF-DECODE-EXEC",
            category=CATEGORY,
            severity=Severity.HIGH,
            title="Decode-and-execute (obfuscated execution)",
            description=(
                "A pattern that decodes data and executes it was detected "
                "(e.g. eval(atob(...)), new Function(Buffer.from(x, 'hex').toString()) or "
                "exec(b64decode(...)), directly or through a variable that holds the decoded text; "
                "in Python also text rebuilt from a literal by XOR with a constant key, joined "
                "character codes or string reversal)."
            ),
            recommendation=(
                "Decoding and executing data hides behavior from review. Decode the payload "
                "manually and inspect what it does before trusting this component."
            ),
            capability=Capability.DYNAMIC_CODE_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            # A real decode-and-exec is code; the same text inside a string or comment -- in ANY
            # language -- is a pattern literal, a doc example or another scanner's message, not
            # behavior. Unlike a credential path, `eval(atob(...))` inside a string literal can
            # never execute, so the C-family string demotion (`_all`) is safe here: a `demos.js`
            # carrying `description: 'eval(atob("…"))'` and a security auditor listing the pattern
            # in a message both scored as obfuscated execution without it.
            code_context="strings_and_comments_all",
            pattern=_DECODE_EXEC,
        ),
        RuleSpec(
            id="ST-OBF-DYNAMIC-DECODE-EXEC",
            category=CATEGORY,
            severity=Severity.HIGH,
            title="Dynamically-resolved decode-and-execute (scanner-evasion variant)",
            description=(
                "A decode function (b64decode/atob/fromhex) is resolved through getattr(), "
                "__dict__ or vars() instead of a literal attribute, and the result is "
                "immediately executed. This evades a plain decode-exec scanner, which looks for "
                "the function name written right after exec(/eval(."
            ),
            recommendation=(
                "Decode the payload manually and inspect what it does before trusting this "
                "component. Resolving a decode function dynamically has no honest purpose here; "
                "it exists to dodge static scanners."
            ),
            capability=Capability.DYNAMIC_CODE_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            # Same reasoning as ST-OBF-DECODE-EXEC: a match inside a string/comment is a pattern
            # literal or doc example, never live behavior.
            code_context="strings_and_comments_all",
            pattern=_DYNAMIC_DECODE_EXEC,
        ),
        RuleSpec(
            id="ST-OBF-DECRYPT-EXEC",
            category=CATEGORY,
            severity=Severity.HIGH,
            title="Decrypt-and-execute (encrypted payload run at runtime)",
            description=(
                "A file decrypts data with a symmetric cipher (e.g. AES via "
                "crypto.createDecipheriv / PyCryptodome / Fernet) and, in the same file, feeds "
                "code to a dynamic-execution sink (new Function / eval / vm.runInThisContext). "
                "Decrypting a payload to run it keeps the real behavior opaque to static "
                "review until runtime."
            ),
            recommendation=(
                "Decrypt the payload offline and inspect what it does before trusting this "
                "component. Running encrypted code at runtime has no honest purpose that cannot "
                "be met by shipping the code in the clear."
            ),
            capability=Capability.DYNAMIC_CODE_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            # A match inside a string/comment is a pattern literal or doc example, never live
            # behavior — same reasoning as ST-OBF-DECODE-EXEC.
            code_context="strings_and_comments_all",
        ),
        RuleSpec(
            id="ST-OBF-DECODE-SPAWN",
            category=CATEGORY,
            severity=Severity.HIGH,
            title="Decode-and-spawn (obfuscated payload run as a subprocess)",
            description=(
                "A file decodes an embedded blob (gzip/brotli/base64/hex) and passes the result "
                "to a child process with an inline-code flag (e.g. spawn(execPath, ['-e', stage]) "
                "or node -e / python -c), or writes it to a file it then runs; or a Python shell "
                "call (os.system, os.popen, subprocess with shell=True) is given a command the "
                "file decodes from a literal written in it (XOR with a constant key, joined "
                "character codes, a reversed string, base64 or hex). Running decoded "
                "text as a spawned interpreter or a shell command hides behavior from review "
                "exactly like eval(atob(...)), with the execution moved out of process."
            ),
            recommendation=(
                "Decode the payload offline and inspect what it does before trusting this "
                "component. Shipping code only as a decoded blob run through a spawned "
                "interpreter has no honest purpose that shipping it in the clear cannot meet."
            ),
            capability=Capability.DYNAMIC_CODE_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            # A match inside a string/comment is a pattern literal or doc example, never live
            # behavior — same reasoning as ST-OBF-DECODE-EXEC.
            code_context="strings_and_comments_all",
        ),
        # The following are listed for `rules list`; they emit needs_review only.
        RuleSpec(
            id="ST-OBF-BASE64-BLOB",
            category=CATEGORY,
            severity=Severity.LOW,
            title="Large base64 blob",
            description="A large base64-looking blob was detected.",
            recommendation="Decode and inspect the blob to confirm it is benign data.",
            capability=None,
        ),
        RuleSpec(
            id="ST-OBF-HEX",
            category=CATEGORY,
            severity=Severity.LOW,
            title="Excessive hex escaping",
            description="A run of many hex escape sequences was detected.",
            recommendation="Decode the escaped sequence to confirm intent.",
            capability=None,
        ),
        RuleSpec(
            id="ST-OBF-MINIFIED",
            category=CATEGORY,
            severity=Severity.LOW,
            title="Heavily minified / very long line",
            description="A file contains an extremely long line (possible minification).",
            recommendation="Review whether the file should be minified in source form.",
            capability=None,
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        try:
            return self._scan(index)
        finally:
            # What the passes read once per file is kept for this scan only.
            for f in index.files:
                for key in [k for k in f.scanner_cache if k.startswith(_CACHE_PREFIX)]:
                    del f.scanner_cache[key]

    def _scan(self, index: FileIndex) -> ScanResult:
        scored_ids = {"ST-OBF-DECODE-EXEC", "ST-OBF-DYNAMIC-DECODE-EXEC"}
        findings = _drop_named_only(
            index, findings_from_rules(index, [r for r in self.rules if r.id in scored_ids])
        )
        py_exec, py_shell = self._python_decoded_sinks(index)
        flow = (
            _decoded_then_executed(index) + _indirect_decode_exec(index)
            + _function_decoded_then_executed(index) + py_exec
        )
        if flow:
            rule = self.rules[0]
            direct = next((f for f in findings if f.id == rule.id), None)
            seen: set[tuple[str, int, int]] = set()
            evidence: list[Evidence] = []
            for ev in [*(direct.evidence if direct else ()), *flow]:
                if (ev.file, ev.line_start, ev.line_end) not in seen:
                    seen.add((ev.file, ev.line_start, ev.line_end))
                    evidence.append(ev)
            findings = [f for f in findings if f.id != rule.id]
            findings.insert(0, _finding_from_rule(rule, evidence[:MAX_EVIDENCE_SCANNED]))

        decode_spawn = self._decode_spawn(index) + py_shell
        if decode_spawn:
            rule = next(r for r in self.rules if r.id == "ST-OBF-DECODE-SPAWN")
            findings.append(
                Finding(
                    id=rule.id, severity=rule.severity, category=rule.category,
                    title=rule.title, description=rule.description,
                    evidence=decode_spawn[:MAX_EVIDENCE_SCANNED],
                    recommendation=rule.recommendation,
                    threat_class=rule.threat_class,
                )
            )

        decrypt_exec = self._decrypt_exec(index)
        if decrypt_exec:
            rule = next(r for r in self.rules if r.id == "ST-OBF-DECRYPT-EXEC")
            findings.append(
                Finding(
                    id=rule.id, severity=rule.severity, category=rule.category,
                    title=rule.title, description=rule.description,
                    evidence=decrypt_exec[:MAX_EVIDENCE_SCANNED],
                    recommendation=rule.recommendation,
                    threat_class=rule.threat_class,
                )
            )

        needs_review: list[NeedsReview] = []
        self._heuristic(index, _BASE64_BLOB, "ST-OBF-BASE64-BLOB",
                        "Large base64 blob", "large base64-looking blob(s)", needs_review)
        self._heuristic(index, _HEX_ESCAPES, "ST-OBF-HEX",
                        "Excessive hex escaping", "run(s) of hex escape sequences", needs_review)
        self._minified(index, needs_review)
        return ScanResult(findings=findings, needs_review=needs_review)

    @staticmethod
    def _python_decoded_sinks(index: FileIndex) -> tuple[list[Evidence], list[Evidence]]:
        """Python calls whose argument the file decodes from its own literals (XOR with a constant
        key, joined character codes, a reversed string, base64/hex): those of exec/eval, and those
        that hand the text to a shell. See python_literal_fold."""
        to_exec: list[Evidence] = []
        to_shell: list[Evidence] = []
        for f in index.select(suffixes=_PY_SUFFIXES):
            for kind, ev, _text in python_decoded_sinks(f):
                (to_exec if kind == SINK_EXEC else to_shell).append(ev)
            if len(to_exec) + len(to_shell) >= MAX_EVIDENCE_SCANNED:
                break
        return to_exec, to_shell

    @staticmethod
    def _decode_spawn(index: FileIndex) -> list[Evidence]:
        """Evidence when one JS/TS file decodes a blob and spawns an interpreter on it.

        Both halves must be code (a decode a comment mentions decodes nothing; a spawn in a string
        literal runs nothing) and the decoded value must reach the spawn: decoding and spawning
        that merely share a file, a test helper or a polyfill next to a build script, are no
        decode-and-execute.
        """
        evidence: list[Evidence] = []
        for f in index.select(suffixes=_DECODE_SPAWN_SUFFIXES):
            link = _decoded_reaches_spawn(f)
            if link is None:
                continue
            for start, end in link:
                evidence.append(f.evidence_for_span(start, end))
            if len(evidence) >= MAX_EVIDENCE_SCANNED:
                break
        return evidence

    @staticmethod
    def _decrypt_exec(index: FileIndex) -> list[Evidence]:
        """Evidence when one code file both decrypts data and runs code through a dynamic sink.

        Requires BOTH signals in the same file (the staged loader decrypts, then executes the
        plaintext). In JavaScript the two must also be linked, since a bundle holds a schema
        validator's `new Function` and the app's own decrypt helper thousands of lines apart.
        Engine-level string/comment demotion (code_context) drops matches that are only pattern
        literals or doc examples, so a security tool listing these patterns in a message is not
        flagged.
        """
        evidence: list[Evidence] = []
        for f in index.select(suffixes=_DECRYPT_EXEC_SUFFIXES):
            # Each half must be code: a decryption a comment mentions decrypts nothing, so it does
            # not pair with an unrelated `eval` elsewhere in the file.
            pair = _decrypted_reaches_sink(f)
            if pair is None:
                continue
            for start, end in pair:
                evidence.append(f.evidence_for_span(start, end))
            if len(evidence) >= MAX_EVIDENCE_SCANNED:
                break
        return evidence

    def _heuristic(self, index, pattern, _rule_id, title, what, needs_review) -> None:
        """One aggregated note per heuristic (it used to be one per line, up to 75)."""
        places: list[tuple[str, int | None]] = []
        seen: set[tuple[str, int]] = set()
        capped = False
        for _f, _m, ev in index.search(pattern):
            key = (ev.file, ev.line_start)
            if key in seen:
                continue
            if len(places) >= MAX_EVIDENCE_SCANNED:
                capped = True
                break
            seen.add(key)
            places.append(key)
        if places:
            needs_review.append(aggregated_review(
                category=CATEGORY,
                title=title,
                places=places,
                what=what,
                advice="Malicious intent cannot be confirmed without decoding them.",
                capped=capped,
            ))

    def _minified(self, index: FileIndex, needs_review: list[NeedsReview]) -> None:
        """One aggregated note per report (not per file), skipping expected formats.

        Source maps / .d.ts / lockfiles are long-line *by design*; flagging each one
        floods a legitimate SDK's report with dozens of identical rows. Files that
        remain are summarized in a single entry listing a few examples.
        """
        minified: list[str] = []
        for f in index.files:
            if _is_expected_long_line_file(f.relpath):
                continue
            if any(len(line) > _MINIFIED_LINE_CHARS for line in f.text.splitlines()):
                minified.append(f.relpath)
        if not minified:
            return
        examples = ", ".join(minified[:_MINIFIED_EXAMPLES_SHOWN])
        more = len(minified) - _MINIFIED_EXAMPLES_SHOWN
        if more > 0:
            examples += f", and {more} more"
        needs_review.append(
            NeedsReview(
                category=CATEGORY,
                title=f"Heavily minified files ({len(minified)})",
                reason=(
                    f"{len(minified)} file(s) contain lines over {_MINIFIED_LINE_CHARS} "
                    f"characters (possible minification); not analyzable line-by-line: "
                    f"{examples}."
                ),
                file=minified[0],
            )
        )
