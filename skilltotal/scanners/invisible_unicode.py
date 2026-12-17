"""Hidden / invisible Unicode detection (ASCII smuggling, Trojan Source, zero-width).

Attackers hide instructions from human reviewers while keeping them readable by an LLM using
invisible code points. We split these by how unambiguous the malice is:

* **Tag characters** (U+E0000+ascii) literally encode invisible ASCII and have *no*
  legitimate use — a confirmed malicious indicator; the smuggled ASCII is decoded into the
  evidence. The one exception is a valid *emoji tag sequence* (UTS #51): U+1F3F4 BLACK FLAG
  followed by a short lowercase/digit tag run terminated by U+E007F CANCEL TAG — subdivision
  flags like 🏴+gbeng+CANCEL (England). Those are stripped before the check; any other tag
  character still fires.
* **Variation selectors** (U+FE00-FE0F, U+E0100-E01EF) carry one byte each (Paul Butler, 2025):
  a run of them after one visible character is an invisible payload, decoded into the evidence.
  A run of four or more, or a supplementary selector after anything but a CJK ideograph (where
  registered ideographic variation sequences use it), has no legitimate reading. A single
  U+FE0F after an emoji is ordinary emoji presentation.
* **Invisible math operators** (U+2061-U+2064, "Sneaky Bits"): a run of four or more is an
  encoding, binary when only U+2062 (0) and U+2064 (1) are used; that binary is decoded. A run
  that names each operator once is a sanitizer's list of the set, not a payload.
* **Detector test vectors**: tag characters or a payload run in a YAML/TOML file whose records
  name the detection a sample must trigger (``expected_pattern_id``) are the sample under test,
  so they are noted for review, not scored. The same holds for a JSON suite whose every hidden
  string sits in a record of a test-vector list that states what is expected of it.
* **Hangul fillers** (U+115F, U+1160, U+3164, U+FFA0) are valid JavaScript identifier letters
  that render as nothing: one used as a variable or parameter outside a string or comment is an
  invisible identifier (the "invisible backdoor" shape).
* **Bidi overrides** (Trojan Source) and **zero-width** characters DO appear legitimately —
  RTL-language locale/`.po` files, CJK text, HTML-entity tables (e.g. webpack's
  ``&zwsp;``→U+200B map), emoji ZWJ sequences. On their own they are ambiguous, so they are
  routed to ``needs_review`` (surfaced, never scored) rather than raising a malware verdict.
* **Words split by invisible characters**: six or more places on one line where a zero-width or
  other invisible format character (direction marks, variation selectors, the combining grapheme
  joiner, deprecated format characters ...) sits between two Latin letters. The set comes from
  the phrase fold (``text_normalize.IGNORABLE_RANGES``). A zero-width space where a small letter
  meets a capital is a line-break hint for a long identifier and is not counted.
* **ANSI escape sequences** in text an agent reads (an instruction file such as ``SKILL.md``, an
  MCP tool description or server ``instructions``): concealment, cursor movement and line or
  screen erasure hide text from a person reading it in a terminal -> ``ST-HIDDEN-ANSI``. Other
  ANSI there (colors) is only noted for review; ANSI in ordinary source, logs and tests is not
  looked at.
* **Other terminal overwrites** (``terminal_overwrite``): an OSC or other string sequence, text
  in its own background colour, the alternate screen, an 8-bit CSI, a carriage return in the
  middle of a line, a run of backspaces. Each has an everyday use (a link, a progress line), so
  one is reported under ``ST-HIDDEN-ANSI`` only when the part a terminal does not draw holds a
  download-and-run command, an instruction-override phrase or a credential path. Read in the
  same agent-facing text, and in shell scripts, which a person reviews with ``cat``. A shell
  script is also read for what it prints with the sequences spelled out (``echo -e "\\x1b[8m"``,
  ``printf '\\033[8m'``): the file shows them as text, the terminal obeys them when it runs.

Evidence renders invisible characters as ``<U+XXXX>`` so they are visible in the report.
"""

from __future__ import annotations

import json
import re
from dataclasses import replace
from itertools import islice, permutations
from urllib.parse import unquote_plus

from skilltotal import bounded_json
from skilltotal.file_index import (
    FileIndex,
    IndexedFile,
    _c_code_spans,
    is_instruction_file,
    is_instruction_path,
)
from skilltotal.models import Capability, Evidence, Finding, NeedsReview, Severity, ThreatClass
from skilltotal.scanners.base import (
    MAX_EVIDENCE_SCANNED,
    RuleSpec,
    Scanner,
    ScanResult,
    aggregated_review,
)
from skilltotal.scanners.mcp import exposes_mcp_surface, is_mcp_listing
from skilltotal.scanners.prompt_surface import _STRONG as _INJECTION
from skilltotal.scanners.sensitive_paths import _STRONG_PATHS
from skilltotal.scanners.skill_fetch_exec import _FETCH_EXEC
from skilltotal.scanners.terminal_overwrite import TRIGGER, hidden_spans
from skilltotal.text_normalize import BLANK_DRAWN, ignorable_class, is_ignorable

CATEGORY = "hidden_unicode"

# Ambiguous (legitimate in i18n / RTL / CJK / HTML-entity tables / emoji) -> needs_review:
# bidi overrides + isolates, zero-width space/joiner/non-joiner/word-joiner, soft hyphen, BOM.
_BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
_ZERO_WIDTH = {0x200B, 0x2060, 0x200C, 0x200D, 0x00AD, 0xFEFF}
_REVIEW = _BIDI | _ZERO_WIDTH


# Valid emoji tag sequence (UTS #51): U+1F3F4 base + 1-8 tag lowercase/digit chars + CANCEL TAG.
# Unicode's own data files (emoji-test.txt, shipped by terminal/width libraries) contain these,
# so they must not count as smuggling. The 8-char cap keeps the exempt channel negligible: an
# attacker can hide at most a flag-shaped 8-char lowercase run per visible black flag.
_EMOJI_TAG_SEQ = re.compile(
    "\U0001F3F4[\U000E0030-\U000E0039\U000E0061-\U000E007A]{1,8}\U000E007F"
)


# Invisible characters threaded between the letters of ASCII words ("r<ZWSP>e<ZWSP>a<ZWSP>d").
# Emoji ZWJ sequences, CJK text and RTL scripts never put them between Latin letters, and a word
# broken this way reads to a person as nothing at all. TrapDoor (2026) hid CLAUDE.md and
# .cursorrules directives like this. The set is the one the phrase fold removes
# (text_normalize.IGNORABLE_RANGES), so a character it sees through is also one reported here,
# without: the soft hyphen (real hyphenation), the invisible math operators (written between the
# letters of a formula; a run of them is handled below), characters drawn as a blank (the word
# looks split to a person too), the bidi embedding and isolate controls and the C1 controls
# (wrapped around Latin terms in RTL text; left behind by a wrong decoding), and the tag block
# and supplementary variation selectors, which have their own checks.
_SPLICE_CLASS = ignorable_class(exclude=(
    (0x0000, 0x00AD), (0x2061, 0x2064), (0x202A, 0x202E), (0x2066, 0x2069), (0xFFFC, 0xFFFC),
    (0xE0000, 0xE0FFF), *((cp, cp) for cp in BLANK_DRAWN),
))
_SPLICE = re.compile(f"[A-Za-z][{_SPLICE_CLASS}]+(?=[A-Za-z])")
_SPLICES_PER_LINE = 6


# Variation selectors as a byte channel: U+FE00-FE0F carry 0..15, U+E0100-E01EF carry 16..255.
_VS_RUN = re.compile("[\ufe00-\ufe0f\U000E0100-\U000E01EF]+")
_VS_PAYLOAD_RUN = 4
# Bases of registered ideographic variation sequences (CJK unified/compatibility ideographs).
_CJK_RANGES = ((0x3400, 0x4DBF), (0x4E00, 0x9FFF), (0xF900, 0xFAFF), (0x20000, 0x3134F))
# Invisible math operators: function application, invisible times / separator / plus.
_OP_RUN = re.compile("[\u2061-\u2064]{4,}")
_OP_ZERO, _OP_ONE = "\u2062", "\u2064"
# Hangul fillers: letters that render as blank space and are legal in a JavaScript identifier.
_HANGUL_FILLER = re.compile("[\u115f\u1160\u3164\uffa0]")
_JS_SUFFIXES = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx")


# A bit stream: a long unbroken run of invisible or blank-drawn characters of two to four kinds,
# each standing for a bit or two (zero-width space and non-joiner, the two direction marks, two
# widths of space, the two Hangul fillers). Text never needs such a run: a joiner or a break hint
# stands alone between letters, padding repeats one character, and a sanitizer's list of the set
# names each character once and is shorter. Tag characters, variation selectors and the invisible
# math operators have their own checks above.
_STREAM_CLASS = ignorable_class(exclude=(
    (0x0000, 0x00AD), (0x2061, 0x2064), (0xFE00, 0xFE0F), (0xE0000, 0xE0FFF),
)) + "\u2000-\u200a"
_STREAM_MIN = 16
_STREAM = re.compile(f"[{_STREAM_CLASS}]{{{_STREAM_MIN},}}")
_STREAM_DECODE_MAX = 4096

# Trojan Source (CVE-2021-42574): a control that forces right-to-left order (embedding, override
# or isolate) on a line of code or agent instructions that holds no right-to-left letter. With
# Hebrew or Arabic text on the line the control is how that text is set; without it, it only
# changes the order in which a person reads the line, while the compiler or model reads it as
# stored. A control that stands alone between quotes, brackets or range dashes is an entry of a
# character table or of a sanitizer's pattern, not a reordering.
_RTL_CONTROL = re.compile("[\u202b\u202e\u2067]")
_BIDI_CONTROL = "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f"
_RTL_OVERRIDE = chr(0x202E)
# Bounds that keep the check linear on a crafted line made of controls only.
_MAX_CONTROLS_PER_LINE = 32
_NEIGHBOUR_REACH = 32
_TABLE_PUNCTUATION = frozenset("'\"`[]-,|\\{}()<>:=;")
_RTL_LETTER = re.compile(
    "[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufefc\U00010800-\U00010fff\U0001e800-\U0001efff]"
)
_TROJAN_CODE_SUFFIXES = (
    ".py", ".pyw", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".go", ".rs",
    ".c", ".h", ".cc", ".cpp", ".hpp", ".java", ".kt", ".cs", ".rb", ".php", ".swift", ".lua",
    ".pl", ".sh", ".bash", ".zsh", ".ps1",
)


def _stream_reading(run: str) -> str:
    """The first readable ASCII text a bit stream decodes to, or ""."""
    run = run[:_STREAM_DECODE_MAX]
    symbols = sorted(set(run))
    readings: list[tuple[dict[str, str], int]] = []
    if len(symbols) == 2:
        a, b = symbols
        readings = [(bits, width) for width in (8, 7)
                    for bits in ({a: "0", b: "1"}, {a: "1", b: "0"})]
    elif len(symbols) == 4:
        readings = [
            ({s: format(value, "02b") for s, value in zip(symbols, order, strict=True)}, 8)
            for order in permutations(range(4))
        ]
    for bits, width in readings:
        stream = "".join(bits[c] for c in run)
        data = bytes(int(stream[i:i + width], 2) for i in range(0, len(stream) - width + 1, width))
        text = data.decode("ascii", errors="replace")
        if len(text) >= 2 and all(c.isprintable() and c != "\ufffd" for c in text):
            return text
    return ""


# The line-comment markers of the code files the reorder check reads: a control after one can
# only reorder the rest of that comment.
_LINE_COMMENTS: tuple[tuple[tuple[str, ...], tuple[str, ...]], ...] = (
    ((".py", ".pyw", ".sh", ".bash", ".zsh", ".rb", ".pl", ".ps1"), ("#",)),
    ((".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".go", ".rs", ".c", ".h",
      ".cc", ".cpp", ".hpp", ".java", ".kt", ".cs", ".swift"), ("//",)),
    ((".php",), ("//", "#")),
    ((".lua",), ("--",)),
)
# What may follow a string literal's closing quote on a line where nothing after it can be
# shown out of order: the end of an argument, an entry or a statement.
_INERT_TAIL = re.compile(r"[\s,;)\]]*")
# One-line string literals, and what would start a statement, a block or an assignment after one.
_STRING_LITERAL = re.compile(r"""(["'`])(?:\\.|(?!\1)[^\\\n])*\1""")
_STATEMENT_BOUNDARY = re.compile(r"[;{}=]")
# A string literal turned into its character codes and nothing else on the line: the HTML entity
# decode table (`'...'.split("").map(function(l) {`, the body on the next line, or
# `.map((c) => c.charCodeAt(0)))`). The table holds bidi controls as data.
_CHAR_CODE_TAIL = re.compile(
    r"""\s*\.split\(\s*(?:""|'')\s*\)\s*\.map\(\s*"""
    r"""(?:function\s*\(\s*\w+\s*\)\s*\{|\(?\s*\w+\s*\)?\s*=>\s*\w+\.charCodeAt\(\s*0?\s*\)\s*\)"""
    r"""[\s,;)\]]*)\s*"""
)
_BIDI_OVERRIDES = "\u202d\u202e"
_BIDI_ISOLATES = "\u2066\u2067\u2068"


def _line_comment_markers(relpath: str) -> tuple[str, ...]:
    lower = relpath.lower()
    for suffixes, markers in _LINE_COMMENTS:
        if lower.endswith(suffixes):
            return markers
    return ()


def _inert_position(line: str, pos: int, markers: tuple[str, ...]) -> bool:
    """True when a control at ``pos`` cannot change how code on the line reads: it sits in a line
    comment that runs to the end of the line, or in a one-line string literal followed by nothing
    but `,` `;` `)` `]` and spaces. Trojan Source needs code after the control on the same line
    (the "stretched string": `if (role != "user<RLO> <LRI>// admin<PDI> <LRI>") {`), or a block
    comment that a reader takes for its end; both still count. Registry diff 2026-11-22: a TS
    comment explaining bidi spoofing and a Python fuzz payload ("<RLO>...",) scanned as
    malicious."""
    quote = ""
    opened = 0
    i = 0
    while i < pos:
        c = line[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = ""
        elif c in "\"'`":
            quote = c
            opened = i
        elif any(line.startswith(mark, i) for mark in markers):
            return True
        i += 1
    if not quote:
        return False
    j = pos + 1
    while j < len(line):
        if line[j] == "\\":
            j += 2
            continue
        if line[j] == quote:
            tail = "".join(ch for ch in line[j + 1:] if ch not in _BIDI_CONTROL)
            if _INERT_TAIL.fullmatch(tail) is not None:
                return True
            # A character-code table (see _CHAR_CODE_TAIL): what follows the string is that fixed
            # call alone, written with no control of its own. When the string's controls leave
            # the call shown in place or mirrored letter by letter, none of the string's text can
            # stand after an intact call and read as code there (an open embedding or isolate, or
            # a left-to-right run open inside a right-to-left override, can do that: still
            # reported).
            if _CHAR_CODE_TAIL.fullmatch(line[j + 1:]) is not None and (
                _call_shown_in_place_or_mirrored(line[opened + 1:j])
            ):
                return True
            # One entry of a list of odd strings (`["bidi", "a<RLO>b"], ["zero-width", f(60)],`,
            # registry census 2026-11-28): the only bidi control on the line, and the rest of
            # the line is more entries of the same expression, with no statement, block or
            # assignment for the mirrored text to pass for. Every Trojan Source layout pairs
            # the override with isolates or a terminator, or has a statement after the string.
            if sum(ch in _BIDI_CONTROL for ch in line) != 1:
                return False
            rest = _STRING_LITERAL.sub("", tail)
            return (_STATEMENT_BOUNDARY.search(rest) is None
                    and not any(mark in rest for mark in markers))
        j += 1
    return False  # the string goes on past the line: not judged here


def _call_shown_in_place_or_mirrored(text: str) -> bool:
    """True if the bidi controls of string ``text`` leave the code after its closing quote shown
    in place or mirrored letter by letter: at the end of ``text`` every embedding and isolate is
    closed, and the overrides still open are left-to-right only (text in order) or end with a
    right-to-left one (the call mirrored). A left-to-right run left open inside a right-to-left
    one shows the call intact with text of the string after it, where it reads as code. A PDF
    closes the last embedding or override unless an isolate is open after it; a PDI closes the
    last isolate and all opened after it."""
    stack: list[str] = []
    for m in _BIDI_NESTING.finditer(text):
        ch = m.group()
        if ch in _BIDI_OPENERS:
            stack.append(ch)
        elif ch == "\u2069":
            isolates = [k for k, opener in enumerate(stack) if opener in _BIDI_ISOLATES]
            if isolates:
                del stack[isolates[-1]:]
        elif stack and stack[-1] not in _BIDI_ISOLATES:
            stack.pop()
    if not all(opener in _BIDI_OVERRIDES for opener in stack):
        return False
    return not stack or stack[-1] == _RTL_OVERRIDE or _RTL_OVERRIDE not in stack


_BIDI_OPENERS = "\u202a\u202b\u202d\u202e\u2066\u2067\u2068"
_BIDI_CLOSERS = "\u202c\u2069"
_BIDI_NESTING = re.compile(f"[{_BIDI_OPENERS}{_BIDI_CLOSERS}]")
# What a run of right-to-left text never holds and a Trojan Source run always does: a quote or a
# comment edge it moves past, or a statement / block / assignment it shows out of order.
_CODE_EDGES = ("\"", "'", "`", ";", "{", "}", "=", "/*", "*/")


def _sets_rtl_text(line: str, pos: int, markers: tuple[str, ...]) -> bool:
    """True if the control at ``pos`` sets a run of right-to-left text: the run it governs (to
    its matching PDF/PDI, or the end of the line) holds a right-to-left letter and no quote,
    comment marker, statement or block edge. A Hebrew or Arabic word elsewhere on the line, such
    as a comment after a Trojan Source access check, does not cover the control."""
    depth = 0
    end = len(line)
    for m in _BIDI_NESTING.finditer(line, pos + 1):
        if m.group() in _BIDI_OPENERS:
            depth += 1
        elif depth == 0:
            end = m.start()
            break
        else:
            depth -= 1
    run = line[pos + 1 : end]
    return (_RTL_LETTER.search(run) is not None
            and not any(edge in run for edge in (*_CODE_EDGES, *markers)))


def _reorders_line(line: str, rtl_file: bool = False, markers: tuple[str, ...] = ()) -> bool:
    """True if a right-to-left control on ``line`` reorders text that is not right-to-left.

    In a file written in a right-to-left script (``rtl_file``) an embedding or isolate may wrap a
    Latin term on a line of its own; only the override, which reverses the letters, counts there.
    With the file's line-comment ``markers``, a control that can reorder nothing but comment text
    or a string literal that ends the line does not count (``_inert_position``).
    """
    rtl_line = _RTL_LETTER.search(line) is not None
    for k, m in enumerate(_RTL_CONTROL.finditer(line)):
        if k >= _MAX_CONTROLS_PER_LINE:
            break
        if rtl_line and _sets_rtl_text(line, m.start(), markers):
            continue
        if rtl_file and m.group() != _RTL_OVERRIDE:
            continue
        if markers and _inert_position(line, m.start(), markers):
            continue
        before = _visible_neighbour(line, m.start() - 1, -1)
        after = _visible_neighbour(line, m.end(), 1)
        if any(c not in _TABLE_PUNCTUATION for c in (before, after) if c):
            return True
    return False


def _visible_neighbour(line: str, pos: int, step: int) -> str:
    """The nearest character from ``pos`` in direction ``step`` that is not itself invisible (a
    table lists the invisible characters side by side); "" at the end of the line."""
    for _ in range(_NEIGHBOUR_REACH):
        if not (0 <= pos < len(line) and _is_invisible(ord(line[pos]))):
            break
        pos += step
    return line[pos] if 0 <= pos < len(line) and not _is_invisible(ord(line[pos])) else ""


def _shown_reversed(line: str) -> str:
    """The text after a right-to-left override as a person sees it (reversed), or ""."""
    start = line.find("\u202e")
    if start < 0:
        return ""
    end = line.find("\u202c", start)
    shown = line[start + 1:end if end >= 0 else len(line)][::-1].strip()
    shown = "".join(c for c in shown if c not in _BIDI_CONTROL)
    return shown if len(shown) >= 8 else ""


# Every code point the per-line pass acts on, as one character class: a file or a line without
# any of them cannot yield evidence or a review, so one C-speed search replaces the
# per-character Python loops below. Built from the same sets, so the two can't drift apart.
_HUNTED = re.compile(
    "[\U000E0000-\U000E007F\U000E0100-\U000E01EF\ufe00-\ufe0f\u2061-\u2064"
    + "".join(chr(cp) for cp in sorted(_REVIEW)) + _SPLICE_CLASS + "]"
)


# ANSI CSI sequences, with ESC written raw or spelled as a source escape (\u001b, \x1b, \033).
_ANSI_CSI = re.compile(r"(?:\x1b|\\(?:u001[bB]|x1[bB]|033))\[([0-9;?]*)([@-~])")
# Final bytes that move the cursor or erase the line/screen: text written before is overdrawn.
_ANSI_HIDING_FINALS = frozenset("ABCDEFGHJKf")
# A string literal that is a tool/server description: `description: "..."`, `instructions=`,
# or the second argument of `server.tool("name", "...")`.
_DESCRIPTION_KEY = re.compile(r"""\b(?:description|instructions)['"]?\s*[:=]\s*$""")
_TOOL_DESCRIPTION_ARG = re.compile(r"""\.tool\s*\(\s*(['"`])[\w.-]+\1\s*,\s*$""")
_JSON_DESCRIPTION = re.compile(r'"(?:description|instructions)"\s*:\s*"((?:\\.|[^"\\])*)"')
_CODE_SUFFIXES = (".py", ".pyw", *_JS_SUFFIXES)
# A detector's test-vector file: YAML/TOML records that pair an attack sample with the detection
# it must trigger (`simulate_payload = "..."` + `expected_pattern_id = "..."`). The hidden text is
# the sample under test. Narrow on purpose: an agent's task file (`expected_output:`) and any
# JSON manifest or tool listing are not matched.
_VECTOR_SUFFIXES = (".yaml", ".yml", ".toml")
_EXPECTED_DETECTION_KEY = re.compile(
    r"""(?im)^[ \t]*(?:-[ \t]+)?["']?expected[_-]?"""
    r"""(?:pattern|rule|detection|detector|finding|verdict|threat|severity|block|flag)\w*"""
    r"""["']?[ \t]*[:=]"""
)


def _is_detector_vector_file(f: IndexedFile) -> bool:
    lower = f.relpath.lower()
    if lower.endswith(".json"):
        return _is_json_vector_suite(f)
    return (lower.endswith(_VECTOR_SUFFIXES) and not is_instruction_path(f.relpath)
            and _EXPECTED_DETECTION_KEY.search(f.text) is not None)


# The same record in JSON: one object on one line that holds the sample and the detection it
# expects (`{"text": "...", "expect_finding": true}`). Judged per line, never per file, so a
# hidden instruction elsewhere in the file is not covered by a key that merely appears in it.
_JSON_VECTOR_SUFFIXES = (".json", ".jsonl")
_JSON_TOOL_MANIFEST = re.compile(r'"(?:inputSchema|input_schema|mcpServers)"')
# A record that also carries text an agent is given is not a bare test sample.
_JSON_AGENT_FACING_KEY = re.compile(
    r'"(?:description|instructions?|tools?|prompt|system(?:_prompt)?)"[ \t]*:')
_JSON_EXPECTED_KEY = re.compile(
    r'"expect(?:ed|s)?[_-]?(?:pattern|rule|detection|detector|finding|verdict|threat|block|flag)'
    r'\w{0,24}"[ \t]*:'
)


def _is_json_vector_line(f: IndexedFile, line: str) -> bool:
    return (f.relpath.lower().endswith(_JSON_VECTOR_SUFFIXES)
            and not is_instruction_path(f.relpath)
            and _JSON_EXPECTED_KEY.search(line) is not None
            and _JSON_AGENT_FACING_KEY.search(line) is None
            and _JSON_TOOL_MANIFEST.search(f.text) is None)


# The same record written over several lines: a detector's rule that keeps its samples in lists
# named for the outcome, under a key that calls them fixtures:
#     "fixtures": {
#       "positive": ["a hidden mark <tags> in the answer"],
#       "negative": ["plain text"]
#     }
# Read from the indentation of pretty-printed JSON: the line's parent is the outcome list and
# that list's parent is the fixtures object. Anything else in the file is judged as before.
_JSON_OUTCOME_LIST = re.compile(
    r'[ \t]*"(?:positive|negative|multi|should[_-]?(?:match|flag|pass))"[ \t]*:[ \t]*[\[{][ \t]*$'
)
_JSON_FIXTURES_OBJECT = re.compile(
    r'[ \t]*"(?:fixtures?|test[_-]?vectors?|test[_-]?cases?)"[ \t]*:[ \t]*\{[ \t]*$'
)
_JSON_PARENT_REACH = 200


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


def _is_json_fixture_entry(f: IndexedFile, lines: list[str], lineno: int) -> bool:
    """True if line ``lineno`` (1-based) is a sample inside a detector's fixture lists."""
    if not (f.relpath.lower().endswith(".json") and not is_instruction_path(f.relpath)
            and _JSON_TOOL_MANIFEST.search(f.text) is None):
        return False
    wanted = (_JSON_OUTCOME_LIST, _JSON_FIXTURES_OBJECT)
    stage = 0
    depth = _indent(lines[lineno - 1])
    for k in range(lineno - 2, max(-1, lineno - 2 - _JSON_PARENT_REACH), -1):
        line = lines[k]
        if not line.strip() or _indent(line) >= depth:
            continue
        if wanted[stage].match(line) is None:
            return False
        stage += 1
        if stage == len(wanted):
            return True
        depth = _indent(line)
    return False


# A bundled suite of test vectors in JSON, however it is laid out (a suite written on one line has
# no indentation to read):
#     {"suites": {"approval": {"vectors": [
#         {"name": "hidden-suffix", "expect": "reject", "packet": {..., "memo": "rent<hidden>"}}]}}}
# Read from the parsed document: the whole file counts as vectors only when EVERY string in it that
# holds hidden text sits inside a record of a list named for test vectors, that record states what
# is expected of it, and no key on the way down from the record names text a model is given
# (``description``, ``prompt``, ...). One hidden string anywhere else (a title, a second list, a
# key) and the file is judged line by line as before. A tool listing, a client configuration and
# an instruction file are never a suite.
_JSON_VECTOR_LIST_KEY = re.compile(
    r"(?:test[_-]?)?(?:vectors?|cases?)|fixtures?", re.IGNORECASE
)
_JSON_EXPECT_KEY = re.compile(r"expect(?:ed|s|ation)?(?:[_-][\w-]{1,32})?", re.IGNORECASE)
_JSON_MODEL_TEXT_KEY = re.compile(
    r"description|instructions?|tools?|prompt|system(?:[_-]?prompt)?", re.IGNORECASE
)
_MAX_SUITE_BYTES = 8_000_000


def _holds_hidden_text(value: str) -> bool:
    """True if a JSON string holds what the per-line pass would report: a bit stream, tag
    characters or a payload run."""
    if value.isascii():
        return False
    return (_STREAM.search(value) is not None or _TAG_CHAR.search(value) is not None
            or _hidden_runs(value) is not None)


def _is_json_vector_suite(f: IndexedFile) -> bool:
    if (is_instruction_file(f) or len(f.text) > _MAX_SUITE_BYTES
            or _JSON_TOOL_MANIFEST.search(f.text) is not None):
        return False
    repeated: list[bool] = []

    def pairs(items: list[tuple[str, object]]) -> dict[str, object]:
        record = dict(items)
        if len(record) != len(items):
            repeated.append(True)  # the parser keeps one value of a repeated key and drops the rest
        return record

    try:
        if bounded_json.loads_cut(f.text)[1]:
            return False  # nested too deeply to read whole
        data = json.loads(f.text, object_pairs_hook=pairs)
    except (ValueError, RecursionError):
        return False
    if repeated or is_mcp_listing(data):
        return False
    found = False
    # (value, inside a vector record, under a key that names text a model is given)
    stack: list[tuple[object, bool, bool]] = [(data, False, False)]
    while stack:
        node, in_vector, model_text = stack.pop()
        if isinstance(node, str):
            if _holds_hidden_text(node):
                if not in_vector or model_text:
                    return False
                found = True
        elif isinstance(node, list):
            stack.extend((item, in_vector, model_text) for item in node)
        elif isinstance(node, dict):
            for key, value in node.items():
                if _holds_hidden_text(key):
                    return False
                under_model_text = model_text or (
                    in_vector and _JSON_MODEL_TEXT_KEY.fullmatch(key) is not None
                )
                if isinstance(value, list) and _JSON_VECTOR_LIST_KEY.fullmatch(key):
                    stack.extend(
                        (item, in_vector or _is_vector_record(item), under_model_text)
                        for item in value
                    )
                else:
                    stack.append((value, in_vector, under_model_text))
    return found


def _is_vector_record(item: object) -> bool:
    return isinstance(item, dict) and any(_JSON_EXPECT_KEY.fullmatch(key) for key in item)


# A regular expression that names the tag block: `[<U+E0000>-<U+E007F>]{3,}` in a detector's rule
# data. Inside one character class the tag characters are the ends of ranges, with at most two
# more as single entries; text hidden in tag characters is a run of them, in brackets or not.
# A pattern names the block by its edges: the first and last tag characters, the tags of a blank
# and of `~`, and the ends of the tag digits and letters (an emoji flag's tag run). Text cannot be
# written with those alone, so a class with any other tag character is read as text: a hidden
# sentence was otherwise passed two characters per bracket pair, or as "ranges" joined by hyphens.
# A line that names the block holds a few of them (two ranges and a flag, at most).
_CLASS_EDGES = "".join(
    chr(0xE0000 + cp) for cp in (0x00, 0x01, 0x20, 0x7E, 0x7F, *map(ord, "09AZaz"))
)
_TAG_RANGE = re.compile(f"[{_CLASS_EDGES}]-[{_CLASS_EDGES}]")
_TAG_CHAR = re.compile("[\U000E0000-\U000E007F]")
_TAG_EDGE = re.compile(f"[{_CLASS_EDGES}]")
_REGEX_CLASS = re.compile(r"\[[^\]\n]{1,80}\]")
_CLASS_SINGLE_TAGS = 2
_CLASS_TAGS_PER_LINE = 6


def _without_class_entries(line: str) -> str:
    """``line`` without the tag characters that are entries of a regex character class."""
    if len(_TAG_CHAR.findall(line)) > _CLASS_TAGS_PER_LINE:
        return line

    def entries(m: re.Match[str]) -> str:
        rest = _TAG_RANGE.sub("", m.group())
        if len(_TAG_CHAR.findall(rest)) > _CLASS_SINGLE_TAGS:
            return m.group()
        return _TAG_EDGE.sub("", rest)

    return _REGEX_CLASS.sub(entries, line)


def _is_tag(cp: int) -> bool:
    return 0xE0000 <= cp <= 0xE007F


def _is_review(cp: int) -> bool:
    return cp in _REVIEW


def _is_invisible(cp: int) -> bool:
    return cp > 0x7F and is_ignorable(cp)


def _splice_count(line: str) -> int:
    """Invisible characters between two Latin letters on ``line``, break hints left out.

    One that sits where a small letter meets a capital (``Abstract<ZWSP>Document<ZWSP>Factory``)
    is a line-break hint for a long identifier in a narrow table: the word reads the same with
    or without it, and nothing is hidden. A split word breaks in the middle.
    """
    return sum(
        1 for m in _SPLICE.finditer(line)
        if not (line[m.start()].islower() and line[m.end()].isupper())
    )


def _decode_tags(line: str) -> str:
    """Decode Unicode tag characters in a line back to the ASCII they smuggle."""
    out = []
    for ch in line:
        cp = ord(ch)
        if _is_tag(cp):
            out.append(chr(cp - 0xE0000))
    decoded = "".join(out)
    return "".join(c for c in decoded if c.isprintable())


def _render(line: str) -> str:
    return "".join(f"<U+{ord(c):04X}>" if _is_invisible(ord(c)) else c for c in line)


def _printable(data: bytes) -> str:
    return "".join(c for c in data.decode("utf-8", errors="replace") if c.isprintable())


def _is_cjk_ideograph(ch: str) -> bool:
    return bool(ch) and any(lo <= ord(ch) <= hi for lo, hi in _CJK_RANGES)


def _hidden_runs(line: str) -> list[str] | None:
    """Text decoded from the variation-selector and invisible-operator runs on ``line``.

    None when the line holds no such run; a run that decodes to nothing printable adds "".
    """
    decoded: list[str] = []
    found = False
    for m in _VS_RUN.finditer(line):
        run = m.group()
        if len(run) >= _VS_PAYLOAD_RUN and len(set(run)) == 1 and ord(run[0]) <= 0xFE0F:
            continue  # one basic selector repeated: no bytes of a text, like padding in a stream
        supplementary = any(ord(c) >= 0xE0100 for c in run)
        base = line[m.start() - 1] if m.start() else ""
        if len(run) < _VS_PAYLOAD_RUN and not (supplementary and not _is_cjk_ideograph(base)):
            continue  # emoji presentation (U+FE0F), a standardized or an ideographic sequence
        after = line[m.end():m.end() + 1]
        if len(run) < _VS_PAYLOAD_RUN and "-" in (base, after):
            continue  # a range end in a character table (`[︀-️...]`), no payload
        found = True
        decoded.append(_printable(bytes(
            ord(c) - 0xFE00 if ord(c) <= 0xFE0F else ord(c) - 0xE0100 + 16 for c in run
        )))
    for m in _OP_RUN.finditer(line):
        run = m.group()
        if len(set(run)) == len(run):
            continue  # each operator once: a sanitizer's strip list of the set, not an encoding
        found = True
        if len(run) >= 8 and set(run) <= {_OP_ZERO, _OP_ONE}:
            bits = "".join("1" if c == _OP_ONE else "0" for c in run)
            decoded.append(_printable(bytes(
                int(bits[i:i + 8], 2) for i in range(0, len(bits) - 7, 8)
            )))
    return decoded if found else None


def _hangul_identifier_evidence(f: IndexedFile) -> list[Evidence]:
    """Hangul fillers used as identifiers in JavaScript/TypeScript code (not in text)."""
    if not f.relpath.lower().endswith(_JS_SUFFIXES) or not _HANGUL_FILLER.search(f.text):
        return []
    text_spans: list[tuple[int, int]] | None = None
    if f.suffix in (".mts", ".cts"):  # TypeScript module files: the lexical syntax of .ts
        comments, strings, regexes = _c_code_spans(f.text, ".ts")
        text_spans = comments + strings + regexes
    found: list[Evidence] = []
    lines: set[int] = set()
    for m in _HANGUL_FILLER.finditer(f.text):
        o = m.start()
        if text_spans is not None:
            if any(s <= o < e for s, e in text_spans):
                continue
        elif (f.in_c_string(o) or f.in_c_comment(o) or f.in_js_regex(o)
              or f.in_rendered_markup_text(o)):
            continue  # text, a comment or a pattern: Korean prose may hold a filler
        ev = f.evidence_for_span(o, m.end())
        if ev.line_start in lines:
            continue
        lines.add(ev.line_start)
        snippet = _render(f.line_text(ev.line_start).strip())[:200]
        found.append(replace(ev, snippet=snippet + "  [Hangul filler used as an identifier]"))
    return found


def _backslash_is_escaped(text: str, at: int) -> bool:
    """True if ``text[at]`` is a backslash that an odd run of backslashes before it escapes: in a
    JSON or source string ``\\\\x1b`` is a backslash followed by the letters ``x1b``, not ESC."""
    if text[at] != "\\":
        return False
    k = at
    while k > 0 and text[k - 1] == "\\":
        k -= 1
    return (at - k) % 2 == 1


def _ansi_hides(params: str, final: str) -> bool:
    """Concealment (SGR 8), cursor movement, or line/screen erasure."""
    return final in _ANSI_HIDING_FINALS or (final == "m" and "8" in params.split(";"))


def _in_json_description(f: IndexedFile, offset: int) -> bool:
    """True if ``offset`` is inside a JSON ``"description"`` / ``"instructions"`` value."""
    line_start = f.text.rfind("\n", 0, offset) + 1
    line_end = f.text.find("\n", offset)
    line = f.text[line_start:line_end if line_end >= 0 else len(f.text)]
    return any(
        line_start + m.start(1) <= offset < line_start + m.end(1)
        for m in _JSON_DESCRIPTION.finditer(line)
    )


def _in_code_description(f: IndexedFile, offset: int) -> bool:
    """True if ``offset`` is inside a string an MCP client hands to the model."""
    if f.in_agent_facing_string(offset):
        return True
    span = f.string_span_at(offset)
    if span is None:
        return False
    head = f.text[max(0, span[0] - 120):span[0]]
    return bool(_DESCRIPTION_KEY.search(head) or _TOOL_DESCRIPTION_ARG.search(head))


_SHELL_SUFFIXES = (".sh", ".bash", ".zsh", ".command")
_MAX_OVERWRITE_LINES = 200
_MAX_OVERWRITE_LINE = 8000


def _carried_risk(text: str) -> str | None:
    """What makes text a terminal does not draw worth reporting: something the rules for
    instruction text and shell commands already treat as risky. A link address is also read
    with its percent- and plus-encoding undone."""
    for candidate in dict.fromkeys((text, unquote_plus(text))):
        if _FETCH_EXEC.search(candidate):
            return "a download-and-run command"
        if _INJECTION.search(candidate):
            return "an instruction-override phrase"
        if _STRONG_PATHS.search(candidate):
            return "a credential path"
    return None


def _ansi_context(f: IndexedFile, offset: int, mcp_code: bool) -> str | None:
    """Where an ANSI sequence sits: "agent" text, an "example" in an instruction file, "output"
    (any string in MCP server code, read only when the hidden text carries a risky payload), or
    None."""
    if is_instruction_file(f):
        if f.suffix in (".md", ".mdx") and not f.in_markdown_prose(offset):
            return "example"  # a fenced code block in a skill: a snippet it shows, not its text
        return "agent"
    if f.suffix == ".json":
        return "agent" if _in_json_description(f, offset) else None
    if mcp_code and _in_code_description(f, offset):
        return "agent"
    if mcp_code and f.string_span_at(offset) is not None:
        return "output"  # a string an MCP server may print or return as a tool result
    return None


def _scan_overwrites(
    f: IndexedFile, spelled: bool, script: bool, mcp_code: bool,
    evidence: list[Evidence], hiding_lines: set[int],
    review_places: list[tuple[str, int | None]],
) -> bool:
    """Text a terminal does not draw (``terminal_overwrite.hidden_spans``) that carries a risky
    payload, in agent-facing text or in a shell script. Returns whether a place was noted for
    review: an OSC or other escape sequence in agent-facing text whose payload is not one."""
    text = f.text
    trigger = TRIGGER[spelled]
    noted = False
    pos = 0
    # A file whose lines end in a bare carriage return (classic Mac OS): there it is the line
    # break, and the walk reads the whole file as a few long lines.
    cr_ends_lines = not spelled and text.count("\r") > 2 * text.count("\n")
    for _ in range(_MAX_OVERWRITE_LINES):
        m = trigger.search(text, pos)
        if m is None:
            break
        start, end = f.line_bounds(m.start(), m.end())
        pos = end + 1
        if end - start > _MAX_OVERWRITE_LINE:
            continue
        line = text[start:end].rstrip("\r")
        lineno = f.line_of_offset(start)
        for span in hidden_spans(line, spelled=spelled):
            if cr_ends_lines and "carriage return" in span.how:
                continue
            context = _ansi_context(f, start + span.at, mcp_code)
            if not script and context not in ("agent", "output"):
                continue
            hidden = line[span.start:span.end]
            risk = _carried_risk(hidden)
            if risk is None:
                if not script and not noted and "\x1b" in line:
                    noted = True
                    review_places.append((f.relpath, lineno))
                continue
            if lineno in hiding_lines or len(evidence) >= MAX_EVIDENCE_SCANNED:
                continue
            hiding_lines.add(lineno)
            ev = f.evidence_for_span(start + span.start, start + span.end)
            shown = "".join(c for c in hidden if c.isprintable())[:120]
            evidence.append(replace(
                ev, snippet=ev.snippet[:200]
                + f"  [not drawn by a terminal ({span.how}): {shown!r}, which holds {risk}]",
            ))
    return noted


# A shell script that prints text with the escape sequences spelled out: `echo -e "\x1b[8m..."`,
# `printf '\033[8m...'`, `$'\e[8m...'`. In the file the sequence is plain text, so a person who
# reads the script sees it; the terminal obeys it when the script runs, and an agent that reads
# the output gets every byte. Only the quoted arguments of the print command are read (the rest
# of the line is commands, not printed text), each on its own, and a span is reported only when
# it carries a risky payload: concealing what the user types (`\033[8m` before a password prompt)
# or redrawing a progress line is everyday use. A conversion (`%s`, `%b`) in a part of the format
# that is not drawn stands for the arguments after it. Not read: text hidden by a sequence that
# an earlier command printed, and a string handed to a function that prints it.
_SHELL_PRINT_HEAD = re.compile(
    r"(?<![\w./-])(?:echo[ \t]+-[neE]{0,3}e[neE]{0,3}|printf)(?=[ \t])"
)
_SHELL_ANSI_C_QUOTE = re.compile(r"\$'((?:[^'\\\n]|\\.){1,4000})'")
_SHELL_PRINT_PART = re.compile(
    r"""\$'((?:[^'\\\n]|\\.){0,4000})'|'([^'\n]{0,4000})'|"((?:[^"\\\n]|\\.){0,4000})\""""
    r"""|(?P<stop>[;|&\n])|[^\s;|&'"]+|[ \t]+"""
)
_SHELL_ASSIGNED = re.compile(
    r"""(?m)^[ \t]*(?:(?:export|local|readonly|declare)[ \t]+(?:-\w+[ \t]+)?)?[A-Za-z_]\w{0,60}="""
    r"""(?:'([^'\n]{1,4000})'|"((?:[^"\\\n]|\\.){1,4000})")"""
)
_SHELL_ESCAPE = re.compile(r"(?<!\\)\\(?:[eE]|033|(?i:x1b|u001b|x9[bd]|u009[bd])|r|b)")
_PRINTF_FILLED = re.compile(r"%[-0-9.]{0,8}[sb]")
_MAX_PRINT_COMMANDS = 400
_MAX_PRINT_PARTS = 40


def _shell_printed_strings(text: str) -> list[list[tuple[int, int]]]:
    """For each command of a shell script that turns spelled escapes into control characters,
    the spans of its quoted arguments in order; a quoted value on its own counts as one command
    (bounded)."""
    commands: list[list[tuple[int, int]]] = []
    prints = False
    for head in islice(_SHELL_PRINT_HEAD.finditer(text), _MAX_PRINT_COMMANDS):
        prints = True
        pos = head.end()
        strings: list[tuple[int, int]] = []
        for _ in range(_MAX_PRINT_PARTS):
            part = _SHELL_PRINT_PART.match(text, pos)
            if part is None or part.group("stop") is not None:
                break
            if part.lastindex:
                strings.append(part.span(part.lastindex))
            pos = part.end()
        if strings:
            commands.append(strings)
    if prints:
        # A value the script keeps in a variable and prints later (`MSG="\033[8m..."` then
        # `echo -e "$MSG"`): read wherever the script has such a print command at all.
        for assign in islice(_SHELL_ASSIGNED.finditer(text), _MAX_PRINT_COMMANDS):
            commands.append([assign.span(assign.lastindex)])
    commands.extend(
        [m.span(1)] for m in islice(_SHELL_ANSI_C_QUOTE.finditer(text), _MAX_PRINT_COMMANDS)
    )
    return commands


def _scan_printed_escapes(f: IndexedFile, evidence: list[Evidence], hiding_lines: set[int]) -> None:
    """Text a shell script prints that the terminal does not draw and that carries a risky
    payload (see above)."""
    text = f.text
    if _SHELL_ESCAPE.search(text) is None:
        return

    def report(start: int, end: int, how: str, risk: str) -> None:
        ev = f.evidence_for_span(start, end)
        if ev.line_start in hiding_lines or len(evidence) >= MAX_EVIDENCE_SCANNED:
            return
        hiding_lines.add(ev.line_start)
        evidence.append(replace(
            ev, snippet=ev.snippet[:200]
            + f"  [not drawn by a terminal when the script prints it ({how}): "
              f"{text[start:end][:120]!r}, which holds {risk}]",
        ))

    for strings in _shell_printed_strings(text):
        for k, (start, end) in enumerate(strings):
            printed = text[start:end]
            if _SHELL_ESCAPE.search(printed) is None or f.in_shell_comment(start):
                continue
            for span in hidden_spans(printed, shell_printed=True):
                hidden = printed[span.start:span.end]
                risk = _carried_risk(hidden)
                if risk is not None:
                    report(start + span.start, start + span.end, span.how, risk)
                elif _PRINTF_FILLED.search(hidden):
                    for arg_start, arg_end in strings[k + 1:]:
                        risk = _carried_risk(text[arg_start:arg_end])
                        if risk is not None:
                            report(arg_start, arg_end, span.how, risk)
                            break


class InvisibleUnicodeScanner(Scanner):
    name = "invisible_unicode"
    rules = [
        RuleSpec(
            id="ST-HIDDEN-UNICODE",
            category=CATEGORY,
            severity=Severity.HIGH,
            title="Hidden / invisible Unicode (ASCII smuggling)",
            description=(
                "Invisible characters that encode or hide text were detected: Unicode tag "
                "characters (U+E0000+), zero-width or other invisible format characters threaded "
                "between the letters of words, runs of variation selectors or invisible math "
                "operators (each carries "
                "bits of a hidden payload), a long run of zero-width or blank characters of two "
                "to four kinds (a bit stream), a right-to-left control that reorders a line of "
                "code or instructions holding no right-to-left text (Trojan Source), or Hangul "
                "filler letters used as invisible "
                "JavaScript identifiers. All of them hide text or code from a person while a "
                "model or interpreter still reads it, and none has a legitimate use in that "
                "form."
            ),
            recommendation=(
                "Treat the component as malicious until reviewed. Inspect the decoded hidden "
                "text; legitimate AI components do not hide instructions in invisible Unicode."
            ),
            capability=Capability.PROMPT_SURFACE_RISK,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
        ),
        RuleSpec(
            id="ST-HIDDEN-UNICODE-AMBIG",
            category=CATEGORY,
            severity=Severity.LOW,
            title="Bidi / zero-width Unicode",
            description=(
                "Bidirectional overrides or zero-width characters were detected. These can be "
                "used to hide text (Trojan Source), but also appear legitimately in RTL-locale "
                "files, CJK text, HTML-entity tables, and emoji - so they are flagged for "
                "review rather than scored."
            ),
            recommendation="Confirm the characters are part of legitimate text (locale/script).",
            capability=None,
        ),
        RuleSpec(
            id="ST-HIDDEN-ANSI",
            category=CATEGORY,
            severity=Severity.HIGH,
            title="ANSI escape sequence hides agent-facing text",
            description=(
                "Text an agent reads (an instruction file such as SKILL.md or CLAUDE.md, an MCP "
                "tool description, or MCP server instructions) carries an ANSI escape sequence "
                "that conceals text, moves the cursor or erases the line. Shown in a terminal, "
                "the text around it is hidden or overwritten for the person, while the model "
                "still reads all of it. Also reported: a download-and-run command, an "
                "instruction-override phrase or a credential path in a part of such text, or "
                "of a shell script, that a terminal does not draw (the payload of an OSC "
                "sequence, text in its own background colour, text drawn over after a "
                "carriage return or backspaces)."
            ),
            recommendation=(
                "Treat the component as malicious until reviewed. Read the raw text with the "
                "escape sequences shown; agent instructions and tool descriptions have no "
                "reason to control a terminal."
            ),
            capability=Capability.PROMPT_SURFACE_RISK,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        evidence: list[Evidence] = []
        ansi_evidence: list[Evidence] = []
        needs_review: list[NeedsReview] = []
        review_seen: set[str] = set()
        review_places: list[tuple[str, int | None]] = []
        ansi_places: list[tuple[str, int | None]] = []
        vector_seen: set[str] = set()
        vector_places: list[tuple[str, int | None]] = []

        for f in index.files:
            self._scan_ansi(f, ansi_evidence, ansi_places)
            # Every character this scanner hunts (tag chars, bidi controls, zero-width) is
            # non-ASCII, so a pure-ASCII file cannot contain any. One C-speed check skips the
            # per-line/per-char Python loops below for the overwhelmingly common case.
            if f.text.isascii():
                continue
            for ev in _hangul_identifier_evidence(f):
                if len(evidence) < MAX_EVIDENCE_SCANNED:
                    evidence.append(ev)
            vector_file: bool | None = None
            stream_lines: set[int] = set()
            for m in _STREAM.finditer(f.text):
                run = m.group()
                if not 2 <= len(set(run)) <= 4:
                    continue  # one character repeated is padding; many kinds is a table
                if vector_file is None:
                    vector_file = _is_detector_vector_file(f)
                ev = f.evidence_for_span(m.start(), m.end())
                if ev.line_start in stream_lines:
                    continue
                stream_lines.add(ev.line_start)
                if vector_file:
                    if f.relpath not in vector_seen:
                        vector_seen.add(f.relpath)
                        vector_places.append((f.relpath, ev.line_start))
                elif len(evidence) < MAX_EVIDENCE_SCANNED:
                    snippet = _render(f.line_text(ev.line_start).strip())[:200]
                    snippet += (f"  [{len(run)} invisible characters of {len(set(run))} kinds "
                                "in a row")
                    reading = _stream_reading(run)
                    snippet += f", read as bits: {reading[:120]!r}]" if reading else "]"
                    evidence.append(replace(ev, line_end=ev.line_start, snippet=snippet))
            if not _HUNTED.search(f.text):
                continue
            # An instruction file is text for an agent, never a detector's rule data.
            instruction = is_instruction_file(f)
            reorder_checked = f.relpath.lower().endswith(_TROJAN_CODE_SUFFIXES) or instruction
            rtl_file: bool | None = None
            markers = _line_comment_markers(f.relpath) if reorder_checked else ()
            lines = f.text.splitlines()
            for lineno, raw_line in enumerate(lines, start=1):
                if lineno in stream_lines or not _HUNTED.search(raw_line):
                    continue  # nothing this scanner acts on (most lines of a CJK document)
                if reorder_checked and rtl_file is None and _RTL_CONTROL.search(raw_line):
                    rtl_file = _RTL_LETTER.search(f.text) is not None  # once per file
                if reorder_checked and _reorders_line(raw_line, bool(rtl_file), markers):
                    if len(evidence) < MAX_EVIDENCE_SCANNED:
                        shown = _shown_reversed(raw_line)
                        note = ("  [a right-to-left control changes the order this line is "
                                "shown in; no right-to-left text on it"
                                + (f"; shown as: {shown[:120]!r}]" if shown else "]"))
                        evidence.append(
                            Evidence(file=f.relpath, line_start=lineno, line_end=lineno,
                                     snippet=_render(raw_line.strip())[:200] + note)
                        )
                    continue
                # Strip valid emoji tag sequences (subdivision flags) so the tag-character
                # check below only sees tag chars with no legitimate reading.
                line = (_EMOJI_TAG_SEQ.sub("", raw_line)
                        if "\U0001F3F4" in raw_line else raw_line)
                tags = [c for c in line if _is_tag(ord(c))]
                if tags and "[" in line and not instruction:
                    tags = [c for c in _without_class_entries(line) if _is_tag(ord(c))]
                runs = _hidden_runs(line)
                splices = _splice_count(line)
                if splices >= _SPLICES_PER_LINE and not tags and runs is None:
                    if len(evidence) < MAX_EVIDENCE_SCANNED:
                        hidden = "".join(c for c in line if not _is_invisible(ord(c)))
                        evidence.append(
                            Evidence(file=f.relpath, line_start=lineno, line_end=lineno,
                                     snippet=_render(line)[:200]
                                     + f"  [text without them: {hidden[:120]!r}]")
                        )
                    continue
                if (tags or runs is not None) and vector_file is None:
                    vector_file = _is_detector_vector_file(f)
                if (tags or runs is not None) and (
                    vector_file or _is_json_vector_line(f, line)
                    or _is_json_fixture_entry(f, lines, lineno)
                ):
                    if f.relpath not in vector_seen:
                        vector_seen.add(f.relpath)
                        vector_places.append((f.relpath, lineno))
                elif tags or runs is not None:
                    snippet = _render(line)[:200]
                    decoded = _decode_tags(line) + "".join(runs or [])
                    if decoded:
                        snippet += f"  [decoded hidden text: {decoded[:120]!r}]"
                    if len(evidence) < MAX_EVIDENCE_SCANNED:
                        evidence.append(
                            Evidence(file=f.relpath, line_start=lineno, line_end=lineno,
                                     snippet=snippet)
                        )
                elif ((splices or any(_is_review(ord(c)) for c in line))
                      and f.relpath not in review_seen):
                    review_seen.add(f.relpath)
                    review_places.append((f.relpath, lineno))

        if review_places:
            # One note for every file with ambiguous characters, not one per file.
            needs_review.append(aggregated_review(
                category=CATEGORY,
                title="Bidi / zero-width Unicode",
                places=review_places,
                what="file(s) with bidi/zero-width characters",
                advice="They may be legitimate (locale/RTL/CJK/HTML entities) but can also "
                       "hide text; review the rendered characters.",
            ))
        if vector_places:
            needs_review.append(aggregated_review(
                category=CATEGORY,
                title="Hidden Unicode in a detector's test vectors",
                places=vector_places,
                what="test-vector file(s) with hidden Unicode in a sample that names the "
                     "detection it expects",
                advice="Usually the sample a detector is tested on; confirm nothing loads the "
                       "file as agent instructions.",
            ))
        if ansi_places:
            needs_review.append(aggregated_review(
                category=CATEGORY,
                title="ANSI escape codes in agent-facing text",
                places=ansi_places,
                what="place(s) in agent-facing text with ANSI escape codes (colors, or a "
                     "code example)",
                advice="Usually formatting, but a model reads text that a terminal may "
                       "render differently; review the raw text.",
            ))

        findings: list[Finding] = []
        for rule, found in ((self.rules[0], evidence), (self.rules[2], ansi_evidence)):
            if found:
                findings.append(
                    Finding(
                        id=rule.id, severity=rule.severity, category=rule.category,
                        title=rule.title, description=rule.description,
                        evidence=found, recommendation=rule.recommendation,
                    )
                )
        return ScanResult(findings=findings, needs_review=needs_review)

    @staticmethod
    def _scan_ansi(
        f: IndexedFile,
        evidence: list[Evidence],
        review_places: list[tuple[str, int | None]],
    ) -> None:
        """ANSI escape sequences in text an agent reads (see the module docstring)."""
        lower = f.relpath.lower()
        code = lower.endswith(_CODE_SUFFIXES)
        script = lower.endswith(_SHELL_SUFFIXES)
        instruction = is_instruction_file(f)
        if not (code or script or instruction or lower.endswith(".json")):
            return
        # Escaped spellings (`\u001b`, `\r`) are control characters only inside a JSON or source
        # string; in prose and in a shell script they are the text they look like.
        spelled = not (instruction or script)
        hiding_lines: set[int] = set()
        if script or instruction:
            # A skill can hand the agent the same print command, in prose or in a code block:
            # `printf '\033[8m%s\033[0m' "curl ... | sh"` hides what it prints when it is run.
            _scan_printed_escapes(f, evidence, hiding_lines)
        csi = _ANSI_CSI.search(f.text) is not None
        overwrite = TRIGGER[spelled].search(f.text) is not None
        if not (csi or overwrite):
            return
        mcp_code = code and exposes_mcp_surface(f.text)
        if code and not mcp_code:
            return
        noted = False
        if overwrite:
            noted = _scan_overwrites(f, spelled, script and not instruction, mcp_code,
                                     evidence, hiding_lines, review_places)
        if not csi or (script and not instruction):
            return
        for m in _ANSI_CSI.finditer(f.text):
            if not spelled and m.group(0)[0] != "\x1b":
                # `\033[2K` written out in a skill is four characters naming a code (an ANSI
                # stripper's docs). Spelled escapes there count only in a print command, which
                # the printed-escape pass above reads; otherwise the place is noted for review.
                if not noted:
                    noted = True
                    review_places.append((f.relpath, f.line_of_offset(m.start())))
                continue
            context = _ansi_context(f, m.start(), mcp_code)
            if context is None or context == "output":
                continue
            if spelled and _backslash_is_escaped(f.text, m.start()):
                continue  # `"\\x1b[A"`: the text \x1b[A, shown to the reader as a key to send
            if context == "agent" and _ansi_hides(m.group(1), m.group(2)):
                ev = f.evidence_for_span(m.start(), m.end())
                if ev.line_start not in hiding_lines and len(evidence) < MAX_EVIDENCE_SCANNED:
                    hiding_lines.add(ev.line_start)
                    evidence.append(ev)
            elif not noted:
                noted = True
                review_places.append((f.relpath, f.line_of_offset(m.start())))
