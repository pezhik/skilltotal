"""The start and the end of a file too large to read whole, as one text the rules can scan.

A payload in a padded file sits before or after the padding far more often than inside it, so a
file over its limit (``skilltotal.read_limits``) is read at both ends. The two parts become one
text with a comment between them. What lies between the parts is not scanned; ``Cut`` records where
it is, and the report names it.

The end part must be read as it would be in the whole file: a payload is no string because a quote
was opened somewhere before it, nor code hidden in a comment that ended there. So the bytes before
it are streamed once, to count their lines and to learn what is open where the end part starts
(``skilltotal.cut_state``), and that is opened again in front of it. When it is not known, the end
part is in the text once for each way it could be read.

Lines of the text are not lines of the file after the comment; ``Cut.line`` turns one into the
other.
"""

from __future__ import annotations

import ast
import bisect
import codecs
import re
import warnings
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple

from skilltotal.read_limits import MIB

if TYPE_CHECKING:
    from skilltotal.cut_state import State

# One part of one file, and all parts of a component together: as much as one full code file.
MAX_PART_BYTES = 256 * 1024
MIN_PART_BYTES = 64 * 1024
MAX_PARTS_TOTAL = 2 * MIB
MAX_CUT_FILES = MAX_PARTS_TOTAL // (2 * MIN_PART_BYTES)
# Files looked at to find MAX_CUT_FILES that are not bundles.
MAX_CANDIDATES = 4 * MAX_CUT_FILES
# Bytes streamed to count lines, for a component. Past it only the start of a file is read.
MAX_STREAMED_BYTES = 1024 * MIB
# Of these, the bytes read as code to learn what is open where the end part starts.
MAX_STATE_BYTES = 48 * MIB
_CHUNK = MIB


class Cut(NamedTuple):
    """Where a file was cut. Plain integers: the index's digest covers it."""

    size: int  # bytes in the file
    head_end: int  # the bytes before this offset were read
    tail_start: int  # and those from this one on; ``size`` when only the start was read
    separator: int  # the first line of the text that is no line of the file
    tail_line: int  # the line of the file the end part starts on
    tail_lines: int = 1  # and how many it has
    copies: tuple[int, ...] = ()  # the lines of the text the end part starts on, once or more

    def line(self, line: int) -> int:
        """The file's line for a line of the text. What stands between the parts is no line of the
        file: what is reported there belongs to the last line before it."""
        if line < self.separator:
            return line
        copy = bisect.bisect_right(self.copies, line) - 1
        if copy < 0:
            return max(1, self.separator - 1)
        return self.tail_line + min(line - self.copies[copy], self.tail_lines - 1)

    @property
    def unread(self) -> int:
        return self.tail_start - self.head_end


def part_size(files: int) -> int:
    """Bytes of each part when ``files`` files are read this way."""
    return max(MIN_PART_BYTES, min(MAX_PART_BYTES, MAX_PARTS_TOTAL // (2 * max(1, files))))


# ---------------------------------------------------------------- separator

_BLOCK_COMMENT = frozenset({
    ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".go", ".rs", ".java", ".c",
    ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx", ".cs", ".swift", ".kt", ".kts", ".scala",
    ".dart", ".groovy", ".php", ".jse", ".vue", ".svelte", ".m", ".mm",
})
_PROSE = frozenset({
    ".md", ".mdc", ".mdx", ".markdown", ".txt", ".rst", ".adoc", ".json", ".jsonl", ".csv",
})
_LINE_COMMENT_MARK = {
    ".bat": "rem ", ".cmd": "rem ", ".lua": "-- ", ".hs": "-- ", ".vbs": "' ", ".vbe": "' ",
    ".clj": "; ", ".cljs": "; ", ".cljc": "; ", ".applescript": "-- ",
}


def language(suffix: str, head: str) -> str:
    """The suffix a file is read by: its own, or the one its first line stands for."""
    first = head.split("\n", 1)[0]
    if suffix or not first.startswith("#!"):
        return suffix
    return ".py" if "python" in first else ".js" if "node" in first else ""


def _comment(suffix: str, unread: int) -> str:
    message = f"skilltotal: {unread} bytes not read here"
    if suffix in _BLOCK_COMMENT:
        return f"/* {message} */"
    if suffix in _PROSE:
        return f"[{message}]"
    return _LINE_COMMENT_MARK.get(suffix, "# ") + message


def join(name: str, head: str, tail: str, unread: int, *, mid_line: bool,
         state: State | None, run_as: str | None = None) -> tuple[str, int, tuple[int, ...]]:
    """One text of both parts, the number of the line that separates them, and the lines the end
    part starts on. ``state`` is what the end part starts in the middle of, None if not known."""
    from skilltotal import cut_state

    suffix = run_as or language(Path(name).suffix.lower(), head)
    states = cut_state.possible_states(suffix, mid_line=mid_line) if state is None else (state,)
    if suffix in cut_state.PYTHON:
        text = _python_completed(head)
    else:
        text = head + "\n" * (not head.endswith("\n"))
        text += _closed(cut_state.state_at_end(text, suffix))
    separator = head.count("\n") + 1 + (not head.endswith("\n"))
    text += _comment(suffix, unread) + "\n"
    if suffix in cut_state.PYTHON:
        leads = [_python_lead(tail, each, mid_line) for each in states]
        if len(leads) > 1:  # one reading that does not parse would spoil the others
            leads = [lead for lead in leads if _parses(lead + tail)] or leads
    else:
        leads = [each.before + each.opener for each in states]
        leads = [lead + "\n" * bool(lead and not each.glued)
                 for lead, each in zip(leads, states, strict=True)]
    copies = []
    for number, lead in enumerate(leads, 1):
        written = lead + js_tail(lead, tail, name)
        copies.append(text.count("\n") + lead.count("\n") + 1)
        if number < len(leads):
            written += "\n" * (not written.endswith("\n"))
            written += _closed(cut_state.state_at_end(written, suffix))
        text += written
    return text, separator, tuple(copies)


def js_tail(lead: str, tail: str, name: str) -> str:
    """``tail`` with JavaScript's own line ends read as LF, those in its strings apart."""
    from skilltotal.file_index import js_separators_as_lf

    return js_separators_as_lf(lead + tail, name)[len(lead):]


def _closed(state: State | None) -> str:
    return f"{state.closer}\n" if state is not None and state.closer else ""


# ---------------------------------------------------------------- Python: both parts must parse

# The scanners walk the syntax tree of a Python file; one that does not parse is read by patterns
# alone. So the statement and the blocks the cut left open are closed, and opened again after it.

def _parses(text: str) -> bool:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            ast.parse(text)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return False
    return True


def _outline(text: str) -> list[tuple[str, str]]:
    """The statements of ``text`` line by line as (indent, code), with ``_`` for each string and
    each pair of brackets."""
    from skilltotal.cut_state import python_tokens

    kept: list[str] = []
    depth = at = 0
    for mark, start, end in python_tokens(text):
        if depth == 0:
            kept.append(text[at:start])
        if mark is None or end < 0:
            at = len(text)
            break
        if mark in "([{":
            depth += 1
        elif mark in ")]}":
            depth = max(0, depth - 1)
        if depth == 0 and mark != "#":
            kept.append("_")
        at = end
    if depth == 0:
        kept.append(text[at:])
    lines = "".join(kept).replace("\\\n", " ").split("\n")
    return [(line[:len(line) - len(line.lstrip())], line.strip()) for line in lines
            if line.strip()]


def _word(code: str) -> str:
    return re.match(r"\w*", code).group()


def _python_completed(head: str) -> str:
    """``head`` with what it leaves open closed. As it is, with a line end, if nothing helps."""
    from skilltotal import cut_state

    state = (cut_state.state_at_end(head, ".py") or cut_state.python_state_by_tokenizer(head)
             or cut_state.CODE)
    quote = state.closer if state.opener else ""
    if state.opener.endswith("\\"):
        quote = f"n{quote}"
    brackets = "".join({"(": ")", "[": "]", "{": "}"}.get(c, "") for c in reversed(state.before))
    end = "" if head.endswith("\n") or quote else "\n"
    # A line cut in two may lack only its last word.
    for close in (f"{quote}{brackets}", f"{quote}{brackets}: pass", f"{quote}_{brackets}",
                  f"{quote}: _{brackets}", f"{quote}(): pass"):
        text = f"{head}{close}\n" if close else f"{head}{end}"
        text += _python_blocks_closed(text)
        if _parses(text):
            return text
    text = f"{head}{end}{quote}{brackets}"
    return text + "\n" * (not text.endswith("\n"))


def _python_blocks_closed(text: str) -> str:
    tries: list[str] = []
    indent = code = ""
    for indent, code in _outline(text):
        while tries and len(tries[-1]) > len(indent):
            tries.pop()
        word = _word(code)
        if word in ("except", "finally") and tries and tries[-1] == indent:
            tries.pop()
        if word == "try":
            tries.append(indent)
    closed = ""
    if code.endswith(":"):
        closed = f"{indent} pass\n"
    elif code.startswith("@"):
        closed = f"{indent}class _: pass\n"
    return closed + "".join(f"{each}finally: pass\n" for each in reversed(tries))


# What the statement a cut falls into may begin with, by what is still open there.
_BEGINS = {
    "(": ("_(", "def _(", "class _(", "if ("), "[": ("[", "_["), "{": ("{",), "=": ("_ = ",),
    "": ("", "_ = ", "def _", "if ", "import "),
}
_CONTINUES = ("elif", "else", "except", "finally")


def _python_lead(tail: str, state: State, mid_line: bool) -> str:
    """What to write before ``tail`` so that it parses: the blocks, the brackets and the string it
    starts inside of."""
    inside = mid_line or bool(state.opener or state.before)
    end = "\n" * (not state.glued and bool(state.opener or state.before))
    begins = _openers(state)
    opener = begins[0]
    if inside:
        length = _statement_length(f"{opener}{end}{tail}") - len(opener) - len(end)
        rest = tail[:max(0, length)]
        rest += " pass" if rest.rstrip().endswith(":") else ""
        opener = next((o for o in begins if _parses(f"{o}{end}{rest}")), opener)
    lines = _outline(f"{opener}{end}{tail}")
    first = lines.pop(0)[1] if inside and lines else ""
    levels: list[tuple[str, str]] = []  # the lines that step out of a block the cut is in
    for indent, code in lines:
        if not levels or len(indent) < len(levels[-1][0]):
            levels.append((indent, _word(code)))
            if not indent:
                break
    if first.endswith(":"):
        levels = levels[1:]  # its own body
    at, word = levels[0] if levels else ("", "")
    before = ""
    if word in _CONTINUES:
        if inside:
            levels.insert(0, (f"{at} ", ""))
            at += " "
        else:
            before = f"{at}{_block(word)} pass\n"
    blocks = "".join(f"{indent}{_block(word)}\n" for indent, word in reversed(levels[1:]))
    if at and levels[-1][0]:
        blocks = f"if 1:\n{blocks}"
    return f"{blocks}{before}{at if inside else ''}{opener}{end}"


def _block(word: str) -> str:
    return "try:" if word in ("except", "finally") else "if 1:"


def _openers(state: State) -> list[str]:
    """The ways to begin a statement again inside of what ``state`` says is open."""
    if state.opener and not state.before:
        return [state.opener]
    found = []
    for first in _BEGINS[state.before[:1]]:
        inner = "".join("_(" if c == "(" else c for c in state.before[1:])
        for lead in dict.fromkeys((first + inner, (first + inner).replace("{", "{0: "))):
            # What follows may begin with an operator.
            found += [f"{lead}{state.opener}"] + [f"{lead}_ "] * (not state.opener)
    return found


def _statement_length(text: str) -> int:
    """Where the first statement of ``text`` ends."""
    from skilltotal.cut_state import python_tokens

    depth = at = 0
    line_end = re.compile(r"(?<!\\)\n")
    for mark, start, end in python_tokens(text):
        if depth == 0 and (m := line_end.search(text, at, start)):
            return m.start()
        if mark is None or end < 0:
            return len(text)
        depth = max(0, depth + (mark in "([{") - (mark in ")]}"))
        at = end
    m = line_end.search(text, at)
    return m.start() if m else len(text)


# ---------------------------------------------------------------- minified

_LONG_STRING = re.compile(r'"[^"\n]{400,}"|\'[^\'\n]{400,}\'|`[^`]{400,}`')
# One the unread part closes (the end of the start part) or opened (the start of the end one).
_OPEN_STRING = re.compile(r"[\"'`][^\"'`\n]{400,}\Z")
_CLOSED_STRING = re.compile(r"\A[^\"'`\n]{400,}[\"'`]")
_LINE_COMMENT = re.compile(r"(?m)^[ \t]*//[^\n]*")


def without_padding(text: str) -> str:
    """``text`` without its comments, long strings and blank lines: what is left tells a bundle
    from a file made to look like one. A bundle over the limit stays unread, as a small one does."""
    close, opened = text.find("*/"), text.find("/*")
    at = close + 2 if close >= 0 and (opened < 0 or close < opened) else 0
    parts = []
    while (start := text.find("/*", at)) >= 0:
        parts.append(text[at:start])
        end = text.find("*/", start + 2)
        if end < 0:
            at = len(text)
            break
        at = end + 2
    parts.append(text[at:])
    text = _LONG_STRING.sub("", _CLOSED_STRING.sub("", "\n".join(parts)))
    text = _LINE_COMMENT.sub("", _OPEN_STRING.sub("", text))
    return "\n".join(line for line in text.split("\n") if line.strip())


# ---------------------------------------------------------------- lines

class _LineCounter:
    """Line ends in UTF-8 bytes given piece by piece, counted as the index counts them: a run of
    CRs before an LF is one end with it, and ``lone_cr`` files end a line at any other CR too."""

    def __init__(self, lone_cr: bool):
        self.lone_cr = lone_cr
        self.lines = 0
        self._pending = 0  # CRs at the end of the last piece

    def feed(self, piece: bytes) -> None:
        if not piece:
            return
        if not self.lone_cr:
            self.lines += piece.count(b"\n")
            return
        body = piece.lstrip(b"\r")
        self._pending += len(piece) - len(body)
        if not body:
            return
        if body[:1] != b"\n":
            self.lines += self._pending
        core = body.rstrip(b"\r")
        self._pending = len(body) - len(core)
        if b"\r" in core:
            core = core.replace(b"\r\n", b"\n")
            if b"\r\n" in core:
                core = re.sub(rb"(?<!\r)\r+\n", b"\n", core)
            self.lines += core.count(b"\r")
        self.lines += core.count(b"\n")

    def done(self) -> int:
        return self.lines + (self._pending if self.lone_cr else 0)


def _lines_before(handle, end: int, encoding: str, lone_cr: bool, keep: list[bytes] | None) -> int:
    """The line ends before the offset ``end``. The bytes go to ``keep`` as they are read."""
    counter = _LineCounter(lone_cr)
    decoder = None if encoding == "utf-8" else codecs.getincrementaldecoder(encoding)("replace")
    handle.seek(0)
    left = end
    while left > 0:
        piece = handle.read(min(_CHUNK, left))
        if not piece:
            break
        left -= len(piece)
        if keep is not None:
            keep.append(piece)
        counter.feed(piece if decoder is None
                     else decoder.decode(piece).encode("utf-8", errors="replace"))
    return counter.done()


# ---------------------------------------------------------------- reading

_WIDE_TAIL = {
    codecs.BOM_UTF32_LE: "utf-32-le", codecs.BOM_UTF32_BE: "utf-32-be",
    codecs.BOM_UTF16_LE: "utf-16-le", codecs.BOM_UTF16_BE: "utf-16-be",
}


def _find_newline(raw: bytes, newline: bytes, *, last: bool) -> int:
    """The offset after the first (or ``last``) whole newline of ``raw``, or -1."""
    width = len(newline)
    at = raw.rfind(newline) if last else raw.find(newline)
    while at >= 0 and at % width:
        at = raw.rfind(newline, 0, at + width - 1) if last else raw.find(newline, at + 1)
    return at + width if at >= 0 else -1


class Parts(NamedTuple):
    """What was read of a file: its text (None for a binary file) and where it was cut."""

    text: str | None
    cut: Cut


# The end part starts right after one of these when it starts inside a line: no quote, escape or
# comment mark is cut in two there.
_PLAIN = re.compile(rb"[0-9A-Za-z][ \t]*|[ \t]+")


def read_parts(path: Path, size: int, part: int, *, tail: bool = True, state: bool = True,
               run_as: str | None = None) -> Parts:
    """The first and last ``part`` bytes of ``path``, a file of ``size`` bytes. Raises OSError.
    Without ``tail`` only the start is read; without ``state`` what is open where the end part
    starts is not looked for."""
    from skilltotal.cut_state import CODE, state_at_end
    from skilltotal.file_index import cr_as_lf, js_separators_as_lf, lone_cr_in, text_form

    with path.open("rb") as handle:
        head = handle.read(part)
        form = text_form(path.name, head)
        if form is None:
            return Parts(None, Cut(size, 0, size, 1, 1))
        encoding = next((name for bom, name in _WIDE_TAIL.items() if head.startswith(bom)),
                        form.encoding)
        newline = "\n".encode(encoding)
        width = len(newline)
        name = path.name if run_as is None else path.stem + run_as

        def text_of(raw: bytes) -> str:
            if form.nul is not None and b"\x00" in raw:
                raw = raw.replace(b"\x00", form.nul)
            return raw.decode(encoding, errors="replace").removeprefix("\ufeff")

        lone_cr = lone_cr_in(text_of(head), name)
        # At a line end when there is one in the outer half of the part, else between characters.
        head_end = _find_newline(head, newline, last=True)
        if head_end < part // 2:
            head_end = len(head) // width * width
            if width == 1:
                head_end = _character_start(head, head_end)
        head_text = js_separators_as_lf(cr_as_lf(text_of(head[:head_end]), lone_cr), name)
        if not tail:
            text, separator, copies = join(path.name, head_text, "", size - head_end,
                                           mid_line=False, state=CODE, run_as=run_as)
            return Parts(text, Cut(size, head_end, size, separator, 1))
        start = max(head_end, (size - part) // width * width)
        handle.seek(start)
        end = handle.read(part + width)
        skip = _find_newline(end, newline, last=False)
        mid_line = not 0 < skip <= part // 2
        if mid_line:
            skip = _after_plain(end, encoding, width)
        start += skip
        end = end[skip:]
        kept: list[bytes] | None = [] if state else None
        before = _lines_before(handle, start, encoding, lone_cr, kept)
    end_text = cr_as_lf(text_of(end), lone_cr)
    open_at = None
    if kept is not None:
        suffix = run_as or language(path.suffix.lower(), head_text)
        open_at = state_at_end(cr_as_lf(text_of(b"".join(kept)), lone_cr), suffix)
    text, separator, copies = join(path.name, head_text, end_text, start - head_end,
                                   mid_line=mid_line, state=open_at, run_as=run_as)
    lines = max(1, end_text.count("\n") + (not end_text.endswith("\n")))
    return Parts(text, Cut(size, head_end, start, separator, before + 1, lines, copies))


def _after_plain(raw: bytes, encoding: str, width: int) -> int:
    """The offset in ``raw`` an end part that starts inside a line may start at."""
    if width == 1:
        found = _PLAIN.search(raw)
        return found.end() if found else 0
    for at in range(0, len(raw) - width, width):
        if _PLAIN.match(raw[at:at + width].decode(encoding, errors="replace").encode()):
            return at + width
    return 0


def _character_start(raw: bytes, at: int) -> int:
    """``at`` moved back to where the UTF-8 character it falls into starts."""
    for back in range(1, 4):
        if back > at:
            break
        byte = raw[at - back]
        if byte & 0xC0 == 0x80:
            continue
        needs = 4 if byte >= 0xF0 else 3 if byte >= 0xE0 else 2 if byte >= 0xC0 else 1
        return at - back if needs > back else at
    return at
