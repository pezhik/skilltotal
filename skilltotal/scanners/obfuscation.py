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
from dataclasses import dataclass, field
from itertools import islice

from skilltotal.concat_normalize import assigned_once
from skilltotal.file_index import (
    FileIndex,
    IndexedFile,
    _js_opens_statement_header,
    _js_regex_end,
)
from skilltotal.models import Capability, Evidence, Finding, NeedsReview, Severity, ThreatClass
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
)
_JS_DECODE_CALL = (
    r"atob\s*\(|Buffer\.from\s*\([^)]*['\"](?:base64|hex)['\"]|" + _HEX_DECODER
    + r"|['\"`](?:\\x[0-9A-Fa-f]{2}|\\u00[0-9A-Fa-f]{2}){8}|" + _JS_CHAR_DECODER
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
    *(rf"{q}{q}\s*\.\s*constructor\s*\.\s*constructor" for q in ("'", '"', "`")),
)
# One alternative per sink, each starting with a literal character. That is what lets the regex
# engine skip ahead to the few places a match can begin; an alternative opening with a group such
# as `(?:eval|Function)` or with `\b` turns that off for the whole regex (it ran five to ten times
# slower over a large package), and a dozen alternatives sharing `eval(` re-test it at every `e`.
_DECODE_EXEC_ALTERNATIVES = (
    rf"exec\s*\(\s*(?:{_PY_DECODE_CALL})",
    # `eval?.(atob(blob))`: the optional-call operator between the name and the paren.
    rf"eval\s*(?:\?\s*\.\s*)?\(\s*(?:{_PY_DECODE_CALL}|{_JS_TEMPLATE_WRAP}(?:{_JS_DECODE_CALL}))",
    # Indirect eval to dodge a literal ``eval(`` token: ``(0, eval)(atob(...))``.
    r"\(\s*0\s*,\s*eval\s*\)\s*\(\s*(?:atob|Buffer\.from)\s*\(",
    rf"Function\s*(?:\?\s*\.\s*)?\(\s*{_JS_TEMPLATE_WRAP}(?:{_JS_DECODE_CALL})",
    # A string handed to a timer is evaluated like eval's: `setTimeout(atob(blob), 0)`.
    rf"set(?:Timeout|Interval)\s*\(\s*{_JS_TEMPLATE_WRAP}(?:{_JS_DECODE_CALL})",
    # eval or the Function constructor reached through Reflect, so no `eval(` token appears:
    # `Reflect.apply(eval, null, [atob(blob)])`, `Reflect.construct(Function, [atob(blob)])`.
    rf"Reflect\s*\.\s*apply\s*\(\s*(?:eval|Function)\s*,[^,()\n]{{0,40}},\s*\[?\s*(?:{_JS_DECODE_CALL})",
    rf"Reflect\s*\.\s*construct\s*\(\s*Function\s*,\s*\[?\s*(?:{_JS_DECODE_CALL})",
    *(rf"{sink}\s*\(\s*(?:{_JS_DECODE_CALL})" for sink in _JS_INDIRECT_SINKS),
)
_DECODE_EXEC = alternation(*_DECODE_EXEC_ALTERNATIVES)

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
    r"Buffer\.from\s*\([^;\n]{0,200}?['\"](?:hex|base64)['\"]"
    r"|(?:window\.|globalThis\.)?atob\s*\("
    r"|" + _HEX_DECODER
    + r"|['\"`](?:\\x[0-9A-Fa-f]{2}|\\u00[0-9A-Fa-f]{2}){8}"
    r")"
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


def _js_code_sink(heads: str) -> re.Pattern[str]:
    """``heads`` (sinks whose code may be the last argument) or a timer, then the variable run."""
    return re.compile(
        rf"(?:(?:{heads})\s*\(\s*(?:[^()\n]{{0,200}},\s*)?|(?:{_JS_TIMER_HEADS})\s*\(\s*)"
        r"([A-Za-z_$][\w$]{0,60})(?:\.toString\(\s*\))?\s*[,)]"
    )


_JS_CODE_SINK = _js_code_sink(_JS_SINK_HEADS)
_PY_DECODED_VARIABLE = re.compile(
    r"(?m)^[ \t]*([A-Za-z_]\w{0,60})\s*=\s*(?:"
    r"bytes\.fromhex\s*\(|(?:binascii\.)?(?:unhexlify|a2b_hex)\s*\("
    r"|codecs\.decode\s*\([^)\n]{0,200}['\"]hex['\"]|(?:\w+\.)?b64decode\s*\("
    r"|[bru]{0,2}['\"](?:\\x[0-9A-Fa-f]{2}){8}"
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
# Every sink above contains one of the first tokens, every decoded source one of the second.
_JS_SINK_TOKENS = (
    "eval", "Function", "setTimeout", "setInterval", "runIn", "Script", "constructor",
)
_PY_SINK_TOKENS = ("exec", "eval", "compile")
_JS_SOURCE_TOKENS = ("Buffer.from", "atob", "hex", "Hex", "HEX", "\\x", "\\u00")
_PY_SOURCE_TOKENS = (
    "fromhex", "unhexlify", "a2b_hex", "codecs", "b64decode", "\\x", "chr", "bytes(", "bytearray(",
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
    r"eval", r"Function", r"\(\s*0\s*,\s*eval\s*\)",
    r"vm\s*\.\s*(?:runInThisContext|runInNewContext|runInContext|compileFunction)",
    *_JS_INDIRECT_SINKS[2:],
))
_JS_SINK_BINDING = re.compile(
    r"(?:const|let|var)\s+([A-Za-z_$][\w$]{0,60})\s*=\s*(?:" + _JS_SINK_HANDLE + r")\s*(?=[;\n\r])"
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
_JS_COPY_TAIL = (
    r"\s*(?:\.\s*(?:replace|replaceAll|trim|trimEnd|trimStart|slice|substring|toString)"
    r"\s*\([^;\n]{0,200}\)\s*){0,4}(?=[;\n\r])"
)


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


_PY_COPY_METHODS = r"(?:decode|strip|lstrip|rstrip|replace|splitlines|split|encode)"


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
        if not decoded:
            continue
        if f.suffix in _JS_SUFFIXES:
            decoded += _decoded_copies(text, decoded)
        else:
            decoded += _py_decoded_copies(text, decoded)
        aliases = _sink_aliases(f, text)
        if aliases and f.suffix in _PY_SUFFIXES:
            sink = re.compile(
                rf"(?:exec|eval|compile|{_names(aliases)})\s*\(\s*([A-Za-z_]\w{{0,60}})\b"
            )
        elif aliases:
            sink = _js_code_sink(rf"{_names(aliases)}|{_JS_SINK_HEADS}")
        runs: dict[str, list[re.Match[str]]] = {}
        script = f.suffix in _JS_SUFFIXES
        for run in sink.finditer(text):
            if _starts_a_word(text, run.start(), before_sink) and not (
                    script and _defines_a_method(text, run)):
                runs.setdefault(run.group(1), []).append(run)
        starts = {name: [r.start() for r in found] for name, found in runs.items()}
        for m in decoded:
            found = runs.get(m.group(1))
            if not found:
                continue
            k = bisect.bisect_left(starts[m.group(1)], m.end())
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


_JS_FLOW_SINK = re.compile(
    # `.call` / `.apply` / `.bind` run the same function with the code in a later argument:
    # `setTimeout.call(null, stage, 0)`.
    r"(?:eval|Function|setTimeout|setInterval)\s*(?:\.\s*(?:call|apply|bind)\s*)?"
    r"(?:\?\s*\.\s*)?\("
    r"|Reflect\s*\.\s*(?:apply|construct)\s*\("
    # Looked up on the global object by a quoted name: `globalThis["setTimeout"](stage, 0)`.
    r"|(?:globalThis|global|window|self)\s*\[\s*(?P<q>['\"`])"
    r"(?:eval|Function|setTimeout|setInterval)(?P=q)\s*\]\s*(?:\?\s*\.\s*)?\("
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
    (None when the file has no escape)."""
    text = f.text
    if "\\u" not in text:
        return text, None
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


def _follow_decode_helpers(flow: _DecodeFlow) -> bool:
    """Fill ``flow.names`` with the functions that return a decode themselves, and the names a call
    to one of them is stored in; True when there is such a function. One hop only, unlike
    ``follow``: in a bundle, one-letter names chain a helper's decoded buffer through unrelated
    values (its length, a delay) into any timer a few thousand characters on."""
    text = flow.text
    helpers: dict[str, tuple[int, int]] = {}
    for start, end in flow.decodes:
        held = flow._holder(start)
        if held is not None and held[1] == -1 and len(helpers) < _MAX_FLOW_NAMES \
                and not _declared_again(text, held[0]):
            helpers.setdefault(held[0], (start, end))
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
            return (f.c_code_view() if code is None else code), f.c_regex_spans()

        flow = _DecodeFlow(text, decodes, reach=_FLOW_REACH, parse_view=parse_view)
        helpers = _follow_decode_helpers(flow)
        direct = _DirectRuns(f, flow)
        for sink in islice(_JS_FLOW_SINK.finditer(text), _MAX_CODE_TRIES):
            if not _sink_starts(text, sink.start()) or f.in_comment(sink.start()) or (
                f.in_c_comment(sink.start()) or f.in_string(sink.start())
                or f.in_c_string(sink.start())
            ):
                continue
            origin = None
            if helpers:
                close = _balanced_end(text, sink.end())
                origin = flow.reaches_launch(
                    sink.start(), sink.end(), close, executed=True, delay=_timer_delay(sink.group())
                )
            if origin is None:
                origin = direct.run_by(sink)
            if origin is None:
                continue
            evidence.append(f.evidence_for_span(*origin))
            evidence.append(f.evidence_for_span(sink.start(), sink.end()))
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
# `f.bind(` where `f` is a plain name or a chain of plain names (`this.refresh.bind(`): what
# comes before the chain is no part of it (not a name, a `.`, a closing bracket or an escape).
_JS_BIND_TARGET = re.compile(
    r"(?:^|(?<=[^\w$.\])\\]))\s*([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*\.\s*bind\s*$"
)
_JS_BIND = re.compile(r"\.\s*bind\s*$")
# Names in a bound chain that may run, or hand back, the bound arguments as code: a sink, a
# function that returns its argument as a string or a wrapper of it (`String.bind(null, x)()`),
# and the members that reach a function's own call machinery.
_JS_BIND_KEEPS = frozenset({
    "eval", "Function", "setTimeout", "setInterval", "setImmediate", "execScript", "Reflect",
    "String", "Object", "Array", "constructor", "call", "apply", "bind",
})
_JS_SINK_WORD = re.compile(
    r"(?<![\w$])(?:eval|Function|setTimeout|setInterval|setImmediate|execScript|Reflect"
    r"|constructor)(?![\w$])"
)


def _sink_alias(view: str, name: str) -> bool:
    """True if ``name`` may stand for a sink: it is given a value that names one or reads a
    bracket (`const e = eval`, `e = (0, eval)`, `e = globalThis["eval"]`, `e = (c) => eval(c)`),
    or is the target of a sink's key in a destructuring (`{ eval: e } = globalThis`). The name
    is searched for first (a literal), its boundary checked after, to keep one pass fast."""
    word = re.escape(name)
    for m in re.finditer(rf"{word}\s*=(?![=>])\s*([^;\n]{{0,160}})", view):
        if not _starts_a_word(view, m.start(), "_$."):
            continue
        value = m.group(1)
        if "[" in value or _JS_SINK_WORD.search(value):
            return True
    for m in re.finditer(rf":\s*{word}(?![\w$])", view):
        if re.search(
            r"(?<![\w$.])(?:eval|Function|setTimeout|setInterval|setImmediate)\s*$",
            view[max(0, m.start() - 40) : m.start()],
        ):
            return True
    return False


def _bound_function(
    view: str, start: int, opener: int, closer: int, aliases: Callable[[str], bool]
) -> bool:
    """True if the bracket at ``opener`` opens the arguments of a `.bind` whose value is a
    function that does not run them as code: the bound target is a plain name or chain of names
    (`this.refresh.bind(this, x)`, `search.bind(null, q)`) with no sink, no string or wrapper
    builtin and no alias of one in it, and the bound function is not called on the spot
    (`String.bind(null, x)()` gives `x` back). Anything else keeps its arguments read."""
    before = view[max(start, opener - 200) : opener]
    target = _JS_BIND_TARGET.search(before)
    if target is None:
        return False
    names = [part.strip() for part in target.group(1).split(".")]
    if any(name in _JS_BIND_KEEPS for name in names):
        return False
    if view[closer + 1 : closer + 40].lstrip().startswith(("(", "?.(")):
        return False
    return names[0] == "this" or not aliases(names[0])


def _timer_delay(head: str) -> int | None:
    """The position of the delay among the arguments of the timer call ``head`` opens
    (`setTimeout(`, `setTimeout.call(`), or None for another sink or for `.apply`."""
    if not re.search(r"set(?:Timeout|Interval)", head) or _JS_ARRAY_SECOND.search(head):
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


def _not_run_spans(
    text: str, start: int, end: int, aliases: Callable[[str], bool]
) -> list[tuple[int, int]]:
    """The parts of a sink's arguments ``text[start:end]`` whose value is not the code run: the
    condition of a conditional expression (`c ? a : b` runs `a` or `b`), an index (`a[i]` runs
    the element), and the arguments of a `.bind` of a plain function (``_bound_function``;
    ``aliases`` gives the names that may stand for a sink). Anything else, a call or an operator
    around a name included, still counts."""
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
        elif text[opener] == "(" and _JS_BIND.search(before) and _bound_function(
            text, start, opener, closer, aliases
        ):
            spans.append((opener + 1, closer))
    return spans


def _executed_view(
    text: str, start: int, end: int, delay: int | None = None, view: str | None = None,
    aliases: Callable[[str], bool] | None = None,
) -> tuple[str, list[tuple[int, int]]]:
    """``text[start:end]`` with the parts ``_not_run_spans`` finds blanked (same length), and
    those spans. ``delay`` is the position of a timer's delay among the arguments: a number of
    milliseconds, never run, so it is blanked too. The arguments are split on ``view`` (the
    text with comments, regex literals and string contents blanked, same offsets) when given, so
    a `?`, `[`, `,` or `.bind(` written in a comment or a regex does not count."""
    structure = text if view is None else view
    if aliases is None:
        def aliases(name: str) -> bool:
            return _sink_alias(structure, name)
    spans = _not_run_spans(structure, start, end, aliases)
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

    def __init__(self, f: IndexedFile, flow: _DecodeFlow) -> None:
        self.f, self.flow, self.text = f, flow, flow.text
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
        self._shadows: _Shadows | None = None
        self._shadows_read = False
        self._plain_code: str | None = None

    def run_by(self, sink: re.Match[str]) -> tuple[int, int] | None:
        """The decode whose value ``sink`` runs as code, if any. Arguments are split on the
        parse view (comments, regex literals and string contents blanked)."""
        text, view = self.text, self.flow.parsed()[0]
        arguments = self._code_arguments(sink)
        for span in arguments:
            origin = self._value(span, sink.start())
            if origin is not None:
                return origin
        function = self.flow._function_at(sink.start())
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

    def _code_arguments(self, sink: re.Match[str]) -> list[tuple[int, int]]:
        text, head = self.text, sink.group()
        view = self.flow.parsed()[0]
        parts = _top_level_parts(view, sink.end(), _balanced_end(text, sink.end()))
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
        piece, skipped = _executed_view(
            self.text, start, end, view=view, aliases=self.flow.sink_aliases
        )
        inline = self.flow.decode_in(start, end, skipped)
        if inline is not None:
            return inline
        read = _expression_names(piece)
        read |= {g.group(1) for name in read if (g := _JS_GLOBAL_PROPERTY.fullmatch(name))}
        for candidate in sorted(read & self.held.keys()):
            for since, origin, declared in self.held[candidate]:
                if not since < before <= since + _FLOW_REACH:
                    continue
                if declared is not None and self._scope_closed(declared, before):
                    continue
                if not self._redeclared(candidate, since, before):
                    return origin
        return None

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
        if self._arrow_parameter(name, since, use):
            return True
        if not self._shadows_read:
            self._shadows_read = True
            f = self.f
            if f.suffix not in (".jsx", ".tsx") and not _JS_OTHER_LINE_ENDS.search(f.text):
                self._shadows = _Shadows(f.c_code_view(), f.c_regex_spans())
        return self._shadows is not None and self._shadows.redeclared(name, since, use)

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


def _names(names: list[str]) -> str:
    return "|".join(re.escape(n) for n in names)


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


_JS_INLINE_DECODER_TOKENS = (
    *_JS_SOURCE_TOKENS, "fromCharCode", "escape",
)
_JS_ENCODING_BINDING = re.compile(
    r"(?:const|let|var)\s+([A-Za-z_$][\w$]{0,60})\s*=\s*['\"`](?:base64(?:url)?|hex)['\"`]"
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
        if not aliases and not encodings and (
            idx is None
            or not any(t in text for t in _JS_SINK_TOKENS)
            or not any(t in text for t in _JS_INLINE_DECODER_TOKENS)
        ):
            continue
        if py:
            decode, heads = _PY_DECODE_CALL, [re.escape(a) for a in aliases]
        else:
            decode = _JS_DECODE_CALL
            if encodings:
                decode += rf"|Buffer\.from\s*\([^)]*,\s*(?:{_names(encodings)})\s*\)"
            heads = [
                r"eval", r"Function", *_JS_INDIRECT_SINKS, *(re.escape(a) for a in aliases)
            ]
        pattern = alternation(*(rf"{h}\s*\(\s*(?:{decode})" for h in heads))
        for m in islice(pattern.finditer(text), _MAX_CODE_TRIES):
            if not _starts_a_word(text, m.start(), "_$."):
                continue
            start, end = _span(idx, m.start(), m.end())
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
    r"(?:window\.|globalThis\.)?\batob\s*\("
)
# `Buffer.from(x, "base64")` decodes. `Buffer.from(x).toString("base64")` encodes, so the encoding
# must be the last argument of the Buffer.from call itself.
_JS_DECODE_ENCODING = re.compile(r"['\"](?:base64(?:url)?|hex)['\"]\s*,?\s*$")
# A launch of a code INTERPRETER (node / python / powershell, or this node binary itself) with an
# inline-code flag -- what makes the child process a code sink rather than an ordinary command.
# The interpreter is required: `-c`, `-e` and `-p` are also ordinary flags of everyday commands
# (`git -c key=val`, `grep -e pat`, `mkdir -p dir`, `sh -c cmd`), and a CLI that decodes a base64
# token and runs git is not a dropper. Shell pipelines of decoded text are ST-OBF-DECODE-EXEC-SH.
_JS_INTERPRETER = (
    r"(?:process\.execPath|process\.argv\[0\]|"
    r"['\"`](?:[\w.:/\\-]*[/\\])?(?:node|nodejs|python[\d.]*|pwsh|powershell)(?:\.exe)?['\"`])"
)
# A name bound once to a code interpreter is accepted where decode-and-spawn wants the
# interpreter (`const bin = process.execPath; spawnSync(bin, ["-e", stage])`).
_JS_INTERPRETER_BINDING = re.compile(
    r"(?:const|let|var)\s+([A-Za-z_$][\w$]{0,60})\s*=\s*" + _JS_INTERPRETER + r"\s*(?=[;\n\r])"
)
_JS_INLINE_CODE_FLAG = r"['\"](?:-e|--eval|-c|-p|--print|-Command|-EncodedCommand|-enc)['\"]"
_JS_SPAWN_EVAL = re.compile(
    r"\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(\s*" + _JS_INTERPRETER
    + r"[^;]{0,200}?" + _JS_INLINE_CODE_FLAG
    # The one-string form: exec(`node -e ${stage}`), execSync("python -c " + stage).
    + r"|\b(?:exec|execSync)\s*\(\s*['\"`](?:[\w.:/\\-]*[/\\])?"
    r"(?:node|nodejs|python[\d.]*|pwsh|powershell)(?:\.exe)?\s+"
    r"(?:-e|--eval|-c|-p|--print|-Command|-EncodedCommand|-enc)\b"
)
# Space between tokens: whitespace and block comments (`stage /* next */ = ...` assigns `stage`).
# Whitespace is read in one run, a comment only where a `/` follows, so the regex cannot
# backtrack between them and stays as fast as a plain `\s*` where there is no comment.
_JS_GAP = r"\s*(?:/\*(?:[^*]|\*(?!/)){0,400}\*/\s*)*"
# How a decoded value travels to a launch: an assignment or `+=`, also to a member (`this.stage`),
# to a name in parentheses (`(stage) = ...`) and with a TypeScript annotation.
_JS_ASSIGNMENT = re.compile(
    r"(?<![\w$.])([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)"
    # Only what can come between a target and its `=`; most names fail here, which keeps the
    # regex fast over a bundle.
    r"(?=[\s)/:+=])"
    rf"(?:{_JS_GAP}\))*"
    rf"(?:\s*:\s*[\w$.<>\[\]| ]{{1,40}}?)?{_JS_GAP}\+?=(?![=>])"
)
# An assignment whose target ends in a bracket: a destructuring pattern (`[stage] = ...`,
# `({ stage } = ...)`) or a member (`list[0] = ...`). See ``_target_names``.
_JS_PATTERN_END = re.compile(rf"[\]}}](?:{_JS_GAP}\))*{_JS_GAP}=(?![=>])")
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


# Where an object literal's keys become variables (see ``_keys_become_variables``).
_JS_WITH_END = re.compile(r"(?<![\w$.])with\s*$")
_JS_OBJECT_ASSIGN_END = re.compile(r"(?<![\w$])Object\s*\.\s*assign\s*$")
_JS_GLOBAL_OBJECT_WORD = re.compile(r"(?<![\w$.])(?:globalThis|global|window|self)(?![\w$])")
# `= globalThis` ending its statement; the name before the `=` is read after (see
# ``_global_aliases``), so the pass starts on a literal and stays fast over a bundle.
_JS_GIVEN_GLOBAL = re.compile(r"=[ \t]*(?:globalThis|global|window|self)[ \t]*(?=[;,)}\n]|$)")
_JS_CALLEE_END = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*$")
_JS_ASSIGNED_TO_END = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*=\s*$")
# Words that stand before a `(` without calling anything.
_JS_NOT_CALLEES = frozenset({
    "if", "while", "for", "switch", "catch", "with", "return", "typeof", "function", "await",
    "yield", "new", "in", "of", "void", "delete", "case", "do", "else", "throw",
})
_MAX_KEY_LEVELS = 8


def _global_aliases(view: str) -> frozenset[str]:
    """Names given the global object in the file (`const g = globalThis`)."""
    names = set()
    for m in _JS_GIVEN_GLOBAL.finditer(view):
        if view[m.start() - 1 : m.start()] in tuple("=!<>+-*/%&|^?"):
            continue  # a comparison or a compound assignment
        name = _JS_ASSIGNED_TO_END.search(view, max(0, m.start() - 80), m.start() + 1)
        if name is not None:
            names.add(name.group(1))
    return frozenset(names)


def _names_global(code: str, aliases: frozenset[str]) -> bool:
    """True if ``code`` names the global object or an alias of it."""
    if _JS_GLOBAL_OBJECT_WORD.search(code):
        return True
    return any(
        re.search(rf"(?<![\w$.]){re.escape(alias)}(?![\w$])", code) for alias in aliases
    )


def _keys_become_variables(
    view: str, brace: int, key: str, aliases: frozenset[str], copied: bool
) -> bool:
    """True if the keys of the object literal opening at ``brace`` may become names code reads
    bare: the literal is anywhere in the object of a `with (...)`, anywhere among the sources of
    an `Object.assign` whose target names the global object or an alias of it, given straight to
    a function whose parameters destructure ``key`` (`go({ stage: x })` with
    `function go({ stage })`), or held by a name whose keys a loop copies onto the global object
    (`for (k in src) globalThis[k] = src[k]`). ``view`` has comments, regex literals and strings
    blanked. `{ cb: atob(data) }` anywhere else is a property."""
    at = brace
    for _ in range(_MAX_KEY_LEVELS):
        opener = _enclosing_opener(view, at, _MAX_DECLARATION_CHARS)
        if opener < 0:
            break
        if view[opener] == "(":
            before = view[max(0, opener - 200) : opener].rstrip()
            if _JS_WITH_END.search(before):
                return True
            if _JS_OBJECT_ASSIGN_END.search(before):
                parts = _top_level_parts(view, opener + 1, _balanced_end(view, opener + 1))
                if parts and _names_global(view[slice(*parts[0])], aliases):
                    return True
            elif at == brace:
                callee = _JS_CALLEE_END.search(before)
                if callee is not None and callee.group(1) not in _JS_NOT_CALLEES and (
                    _destructures_key(view, callee.group(1), key)
                ):
                    return True
        at = opener
    return _copied_to_global(view, brace, copied)


_JS_FUNCTION_WORD_END = re.compile(r"(?<![\w$.])function\s*\*?\s*$")


def _destructures_key(view: str, name: str, key: str) -> bool:
    """True if a function ``name`` is declared with a destructuring parameter that names
    ``key`` (`function go({ stage })`, `const go = ({ stage }) => ...`). The name is searched
    for first (a literal), the declaration around it checked after."""
    word = re.escape(name)
    key_word = re.compile(rf"(?<![\w$.]){re.escape(key)}(?![\w$])")
    heads = re.finditer(rf"{word}\s*(?:=\s*(?:async\s*)?(?:function\b[^(]{{0,60}})?)?\(", view)
    for m in islice(heads, 4 * _MAX_NAME_USES):
        if not _starts_a_word(view, m.start(), "_$."):
            continue
        if "=" not in m.group() and not _JS_FUNCTION_WORD_END.search(
            view, max(0, m.start() - 30), m.start()
        ):
            continue  # a call, not a declaration
        params = view[m.end() : _balanced_end(view, m.end())]
        if "{" in params and key_word.search(params):
            return True
    return False


def _global_copies(view: str, aliases: frozenset[str]) -> bool:
    """True if the file assigns a computed property of the global object or an alias of it
    (`globalThis[k] = ...`)."""
    owners = "|".join(["globalThis", "global", "window", "self", *map(re.escape, aliases)])
    for m in re.finditer(rf"(?:{owners})\s*\[[^\]]{{1,80}}\]\s*=(?![=>])", view):
        if _starts_a_word(view, m.start(), "_$."):
            return True
    return False


def _copied_to_global(view: str, brace: int, copied: bool) -> bool:
    """True if the object literal at ``brace`` is given to a name whose keys the file walks
    (`for (k in src)`, `Object.keys(src)`) and ``copied``: the file assigns a computed property
    of the global object (``_global_copies``)."""
    if not copied:
        return False
    held = _JS_ASSIGNED_TO_END.search(view, max(0, brace - 100), brace)
    if held is None:
        return False
    word = re.escape(held.group(1))
    for m in re.finditer(
        rf"in\s+{word}(?![\w$.(])"
        rf"|Object\s*\.\s*(?:keys|entries|getOwnPropertyNames)\s*\(\s*{word}\s*\)",
        view,
    ):
        if m.group().startswith("O") or _starts_a_word(view, m.start(), "_$."):
            return True
    return False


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
) -> list[str] | None:
    """The names the declared destructuring pattern ``text[opener:closer + 1]`` gives the value
    at ``offset`` to, when the right side (from ``value_at`` to ``end``) is a literal of the same
    kind and nothing else (`const [a, b] = [x, y]`, `const { a, b } = { a: x, b: y }`): the name
    at the same position or under the same plain key (a `...rest` takes what is left). Split on
    ``view``, where comments, regex literals and strings are blanked (same offsets).

    None whenever that cannot be told, so the caller treats every name as holding the value: an
    assignment that is no declaration (`[b, a] = [a, b]` swaps values that are read again), a
    right side that is no literal, a spread, a computed key, a getter or method, or a regex
    literal in either bracket (the lexer may have taken a division for one)."""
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


def _plain_key(text: str, span: tuple[int, int]) -> str:
    """The key of an object literal item that is a plain property, `k: v`, `"k": v` or the
    shorthand `k`; empty for a getter, a method, a computed key or anything else."""
    piece = text[span[0] : span[1]]
    m = _JS_ITEM_KEY.match(piece)
    if m is None or piece.lstrip().startswith("..."):
        return ""
    after = piece[m.end() :].lstrip()
    return (m.group(1) or m.group(3) or "") if after == "" or after.startswith(":") else ""


def _matching_opener(text: str, closer: int) -> int:
    """The bracket that the one at ``closer`` closes, within ``_MAX_DECLARATION_CHARS``, or -1."""
    depth = 0
    for i in range(closer, max(-1, closer - _MAX_DECLARATION_CHARS), -1):
        ch = text[i]
        if ch in ")]}":
            depth += 1
        elif ch in "([{":
            depth -= 1
            if depth == 0:
                return i
    return -1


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


def _matches_in_code(f: IndexedFile, pattern: re.Pattern[str]) -> Iterator[re.Match[str]]:
    """The matches of ``pattern`` that are code: not in a comment or a string literal."""
    for k, m in enumerate(pattern.finditer(f.text)):
        if k >= _MAX_CODE_TRIES:
            return
        at = m.start()
        if not (f.in_comment(at) or f.in_string(at) or f.in_c_comment(at) or f.in_c_string(at)):
            yield m


def _first_in_code(f: IndexedFile, pattern: re.Pattern[str]) -> re.Match[str] | None:
    """The first match of ``pattern`` that is code: not in a comment or a string literal."""
    return next(_matches_in_code(f, pattern), None)


def _balanced_end(text: str, start: int, *, statement: bool = False) -> int:
    """Where the bracket opened just before ``start`` closes, or with ``statement`` where the
    statement starting at ``start`` ends. Skips quoted strings and the text of a template literal,
    whose ``${...}`` values are read as code. Gives up ``_FLOW_REACH`` characters on.

    A quote in a template's text opens no string: read as one, the apostrophe of
    `` `karagoz's runner did not answer` `` hid the call's closing brackets, and the arguments of a
    timer ran on to a decode compared by an HMAC check thirty lines below (fresh sample,
    2026-12-14). Comments and regex literals are skipped too, so a backtick in one
    (`.replace(/`/g, '')`, `// drop the ` mark`) opens no template that would hide the brackets
    after it (boundary review, 2026-12-14)."""
    stop = min(len(text), start + _FLOW_REACH)
    floor = 0 if statement else 1
    depth = floor
    quote = ""
    in_template = False
    values: list[int] = []  # the depth outside each open `${`, innermost last
    parens: list[bool] = []  # per open `(`: does it open an if/while/for/with header
    header_closes: set[int] = set()  # the `)` of such headers: a `/` after one opens a regex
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
        elif ch == "/" and (regex_end := _js_regex_end(text, i, header_closes)) is not None:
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
_JS_CONTROL_WORD = re.compile(r"\b(?:if|for|while|switch|catch|with)\s*$")
_MAX_SCOPE_LEVELS = 12
_SCOPE_REACH = 60_000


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
                return _JS_CONTROL_WORD.search(code, max(0, j - 12), j) is None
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


def _plain_code_view(f: IndexedFile) -> str:
    """The code view of ``f`` when its brackets can be paired on it, else "": not for markup
    (`.jsx`, `.tsx`, a tag or an HTML-like comment) or line ends the lexer does not know."""
    if f.suffix in (".jsx", ".tsx") or _JS_OTHER_LINE_ENDS.search(f.text):
        return ""
    code = f.c_code_view()
    return "" if _JS_NOT_PLAIN_CODE.search(code) else code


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
# HTML-like comment.
_JS_NOT_PLAIN_CODE = re.compile(
    r"(?:^|(?<![\w$)\]\"'`<\s])(?<!\+\+)(?<!--))\s{0,20}<[A-Za-z_$]|</|/>|<!--|-->"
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

    def __init__(self, code: str, regexes: Sequence[tuple[int, int]] = ()) -> None:
        self.code = code
        self.opens: list[int] = []
        self.closes: list[int] = []
        self.parent: list[int] = []
        self.at: dict[int, int] = {}  # offset of an opening bracket -> its index
        # block -> name -> where the block declares it; and every such place.
        self.declared: dict[int, dict[str, int]] = {}
        self.sites: set[int] = set()
        self.slashes: list[int] = []
        if _JS_NOT_PLAIN_CODE.search(code):
            return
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
            elif stack:
                self.closes[stack.pop()] = m.start()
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
        """The index of the innermost bracket pair holding ``pos``, or -1 at the top level."""
        i = bisect.bisect_right(self.opens, pos) - 1
        while i >= 0 and self.closes[i] < pos:
            i = self.parent[i]
        return i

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
    # `?`, `,`, `[` or `.bind(` in a comment or a regex does not count. Without it, ``text``.
    parse_view: Callable[[], tuple[str, list[tuple[int, int]]]] | None = None

    def parsed(self) -> tuple[str, list[tuple[int, int]]]:
        """``parse_view()``, read once."""
        if self._parsed is None:
            self._parsed = self.parse_view() if self.parse_view is not None else (self.text, [])
        return self._parsed

    def sink_aliases(self, name: str) -> bool:
        """``_sink_alias`` on the parse view, once per name."""
        known = self._sink_names.get(name)
        if known is None:
            known = self._sink_names[name] = _sink_alias(self.parsed()[0], name)
        return known

    def __post_init__(self) -> None:
        self._parsed: tuple[str, list[tuple[int, int]]] | None = None
        self._aliases: frozenset[str] | None = None
        self._copied = False
        self._sink_names: dict[str, bool] = {}
        self.declared: dict[str, tuple[str, int]] = {}
        self.again: dict[str, list[tuple[int, tuple[int, int], tuple[str, int]]]] = {}
        self._code: str | None = None
        self.assignments = list(_JS_ASSIGNMENT.finditer(self.text))
        self.functions = list(_JS_FUNCTION.finditer(self.text))
        self.decode_starts = [start for start, _ in self.decodes]
        self.assignment_starts = [m.start() for m in self.assignments]
        self.function_starts = [m.start() for m in self.functions]
        self.statement_ends: dict[int, int] = {}
        self._patterns: list[re.Match[str]] | None = None
        self._pattern_ends: list[int] = []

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
            if self._aliases is None:
                self._aliases = _global_aliases(view)
                self._copied = _global_copies(view, self._aliases)
            if brace >= 0 and _keys_become_variables(
                view, brace, name, self._aliases, self._copied
            ):
                found.append((name, offset))
        found += self._caught(offset)
        found += [
            (glob.group(1), since) for name, since in found
            if (glob := _JS_GLOBAL_PROPERTY.fullmatch(name)) is not None
        ]
        return found

    def _pattern_targets(self, offset: int) -> list[tuple[str, int]]:
        """The names an assignment to a pattern or a member gives the value at ``offset`` to."""
        if self._patterns is None:
            self._patterns = list(_JS_PATTERN_END.finditer(self.text))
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

    def _statement_end(self, assignment: re.Match[str]) -> int:
        at = assignment.start()
        if at not in self.statement_ends:
            self.statement_ends[at] = _balanced_end(self.text, assignment.end(), statement=True)
        return self.statement_ends[at]

    def _function_at(self, offset: int) -> tuple[str, int, int] | None:
        """The named function whose body holds ``offset``: its name and parameter list span."""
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
        k = bisect.bisect_right(self.assignment_starts, offset) - 1
        if k >= 0:
            assignment = self.assignments[k]
            if assignment.end() <= offset:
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
            if name in self.names:
                # The name is given the value again in a declaration of its own (another
                # function's `var s`): kept, so a read in that scope still counts.
                again = self.again.setdefault(name, [])
                if declared is not None and len(again) < _MAX_NAME_USES:
                    again.append((since, origin, declared))
                continue
            self.names[name] = (since, origin)
            if declared is not None:
                self.declared[name] = declared
            queue.extend((use, origin) for use in self._uses(name, since))

    def _declaration(self, offset: int) -> tuple[str, int] | None:
        """``(var | let | const, offset)`` when the value at ``offset`` lands in a name by that
        name's own declaration (`var s = ...`); None for an assignment to a name declared
        elsewhere, a later name of a declaration list, or a function's result."""
        k = bisect.bisect_right(self.assignment_starts, offset) - 1
        if k < 0:
            return None
        assignment = self.assignments[k]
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
        uses = re.compile(rf"(?<![\w$.]){re.escape(name)}(?![\w$])").finditer(
            text, max(since, 0) if self.reach is not None else 0, stop
        )
        return [
            use.start() for use in islice(uses, _MAX_NAME_USES)
            if use.start() > since and not self._redeclared(name, since, use.start())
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
                self.text, start, end, delay, self.parsed()[0], self.sink_aliases
            )
        else:
            code, skipped = self.text[start:end], []
        inline = self.decode_in(start, end, skipped)
        if inline is not None:
            return inline
        read = _expression_names(code)
        # `globalThis.stage` reads the global variable `stage`.
        read |= {g.group(1) for name in read if (g := _JS_GLOBAL_PROPERTY.fullmatch(name))}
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
            _executed_view(text, args, close, delay, self.parsed()[0], self.sink_aliases)[0]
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
    ident = rf"(?<![\w$.]){re.escape(name)}(?![\w$])"
    writes = re.compile(
        ident + r"\s*(?:\*\*|<<|>>>?|\?\?|&&|\|\||[-+*/%&|^])?=(?![=>])"
        r"|[\[{][^\[\]{}=;]{0,200}?" + ident + r"[^\[\]{}=;]{0,200}?[\]}]\s*\)?\s*=(?![=>])"
    )
    return sum(1 for _ in islice(writes.finditer(text), 2)) == 1


def _in_template_value(text: str, at: int) -> bool:
    """True if ``at`` sits in the ``${...}`` of a template literal: a string, but code."""
    opened = text.rfind("${", max(0, at - 200), at)
    return opened >= 0 and "}" not in text[opened:at]


def _js_decodes(f: IndexedFile, text: str | None = None) -> list[tuple[int, int]]:
    """The spans of the decode calls in ``f`` that are code, read in ``text`` (by default the
    file's own; any view given keeps the file's offsets)."""
    if text is None:
        text = f.text
    decodes = []
    for m in islice(_JS_DECODE_SOURCE.finditer(text), _MAX_CODE_TRIES):
        at = m.start()
        if (
            f.in_comment(at) or f.in_c_comment(at) or f.in_string(at)
            or (f.in_c_string(at) and not _in_template_value(text, at))
        ):
            continue
        if m.group().startswith("Buffer"):
            args = text[m.end() : _balanced_end(text, m.end())]
            if not _JS_DECODE_ENCODING.search(args):
                continue
        decodes.append((m.start(), m.end()))
    return decodes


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
        sinks += _matches_in_code(f, through_name)
    # Most bundles that decode something launch nothing: they stop here, before any flow is built.
    stdin_sinks = _stdin_program_sinks(f)
    if not sinks and not stdin_sinks and "writeFile" not in f.text:
        return None
    flow = _DecodeFlow(f.text, decodes)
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
    flow = _DecodeFlow(f.text, decrypts + rsa)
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
        scored_ids = {"ST-OBF-DECODE-EXEC", "ST-OBF-DYNAMIC-DECODE-EXEC"}
        findings = findings_from_rules(index, [r for r in self.rules if r.id in scored_ids])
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
