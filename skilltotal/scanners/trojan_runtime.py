"""Two runtime shapes of a trojaned package that the generic network and process rules do not join.

* ``ST-NODE-DOWNLOAD-RUN-SCRIPT``: a Node.js file downloads a Windows script (``.bat``, ``.cmd``,
  ``.ps1``, ``.vbs``, ``.hta``) into the temporary folder and starts that same file with a
  ``child_process`` call. The script is not in the package; the host that serves it decides what
  runs. Downloading a data file, or saving a script without starting it, is not this.
* ``ST-TELEGRAM-SESSION-EXFIL``: one file talks to the Telegram bot API, names where the Telegram
  desktop client keeps its login session (``tdata``) and uploads a file. A bot that only sends a
  message or a report names no session store.

Matching is by the same path literal or the same variable name inside one file; nothing is run.
"""

from __future__ import annotations

import re
import string
from collections.abc import Callable, Sequence

from skilltotal.file_index import FileIndex, IndexedFile
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule
from skilltotal.text_normalize import JS_ASCII_ESCAPE, js_unescaped, original_span

R_NODE_DOWNLOAD_RUN = "ST-NODE-DOWNLOAD-RUN-SCRIPT"
R_TELEGRAM_SESSION = "ST-TELEGRAM-SESSION-EXFIL"

# JSX and TSX are JavaScript and TypeScript with markup in them: the same code runs from them.
_NODE_SUFFIXES = (".js", ".jsx", ".cjs", ".mjs", ".ts", ".tsx", ".mts", ".cts")
_CODE_SUFFIXES = (*_NODE_SUFFIXES, ".py", ".pyw")

# --- Node.js: a downloaded script in the temporary folder, then started ---------------------
_REQUEST = re.compile(
    r"(?<![\w$.])fetch\s*\(|\baxios\b|\bgot\s*\(|\bhttps?\s*\.\s*(?:get|request)\s*\("
    r"|\brequire\(\s*[\"'](?:node:)?https?[\"']\s*\)\s*\.\s*(?:get|request)\s*\("
)
_SCRIPT_LITERAL = re.compile(
    r"[\"'`](?P<path>[^\"'`\n]{0,80}?(?P<base>[\w.-]{1,60}\.(?:bat|cmd|ps1|vbs|hta)))[\"'`]",
    re.IGNORECASE,
)
_TEMP_FOLDER = re.compile(
    r"\btmpdir\s*\(|\bprocess\s*\.\s*env\s*\.\s*(?:TEMP|TMP|TMPDIR)\b|%TEMP%|%TMP%|[\"'`]/tmp\b",
    re.IGNORECASE,
)
_BINDING = re.compile(
    r"(?:\b(?:const|let|var)\s+)?(?<![\w$])([A-Za-z_$][\w$]{0,40})\s*=\s*[^;\n]{0,160}$"
)
_WRITE_CALL = re.compile(
    r"\b(?:createWriteStream|writeFile|writeFileSync|copyFile|copyFileSync|pipeline)\s*\("
    r"(?P<args>[^\n;]{0,200})"
)
_RUN_CALL = re.compile(
    r"(?<![\w$.])(?:(?:child_process|cp)\s*\.\s*)?"
    r"(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)\s*\((?P<args>[^\n;]{0,200})"
)


def _uses(args: str, names: set[str]) -> bool:
    return any(re.search(r"(?<![\w$.])" + re.escape(n) + r"(?![\w$])", args) for n in names)


# A script whose whole text is a literal in this file is not downloaded: what runs is in the
# package for review. Its `${...}` may name only paths the file builds itself (a temp folder, a
# file in it), and its text may not fetch or decode anything in turn.
_PATH_BINDING = re.compile(
    r"(?<![\w$.])(?:const|let|var)\s+([A-Za-z_$][\w$]{0,60})\s*=\s*(?:await\s+)?"
    r"(?:(?:path|fs|os|fsp|promises)\s*\.\s*)?"
    r"(?:join|resolve|mkdtemp|mkdtempSync|tmpdir)\s*\("
)
_ANY_BINDING = re.compile(
    r"(?<![\w$.])([A-Za-z_$][\w$]{0,60})\s*(?:\*\*|<<|>>>?|\?\?|&&|\|\||[-+*/%&|^])?=(?![=>])"
)
_SCRIPT_FETCHES = re.compile(
    r"(?i)https?://|\b(?:iwr|irm|iex|curl|wget|bitsadmin|certutil|mshta|regsvr32)\b"
    r"|Invoke-(?:WebRequest|RestMethod|Expression)|Download(?:String|File|Data)|Net\.WebClient"
    r"|FromBase64String|-e(?:nc(?:odedcommand)?)?\s"
)
_JS_REGEX_LITERAL = re.compile(r"(?<=[(,=:\[!&|?{};])\s*/(?:\\.|[^/\n\\])+/[a-z]{0,6}")
_JS_QUOTED = re.compile(r"\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'")
_JS_NAME = re.compile(r"(?<![\w$.])[A-Za-z_$][\w$]*")


def _content_start(f: IndexedFile, open_at: int, stop: int) -> int | None:
    """Where the second argument of the call whose ``(`` is at ``open_at`` starts."""
    text, depth, i = f.text, 0, open_at + 1
    while i < stop:
        span = f.string_span_at(i)
        if span is not None and span[0] == i:
            i = span[1]
            continue
        ch = text[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                return None
            depth -= 1
        elif ch == "," and depth == 0:
            j = i + 1
            while j < stop and text[j] in " \t\r\n":
                j += 1
            return j
        i += 1
    return None


def _interpolations(literal: str) -> list[str]:
    """The expressions inside ``${...}`` of a template literal's text (outer level)."""
    found, i = [], 0
    while True:
        i = literal.find("${", i)
        if i < 0:
            return found
        depth, k = 1, i + 2
        while k < len(literal) and depth:
            depth += {"{": 1, "}": -1}.get(literal[k], 0)
            k += 1
        found.append(literal[i + 2:k - 1])
        i = k


def _inline_script_write(f: IndexedFile, write: re.Match[str], paths: frozenset[str]) -> bool:
    """True if the write's content is one literal of this file that fetches nothing and whose
    interpolations name only paths the file builds (``path.join(dir, "in.bin")``)."""
    open_at = write.start("args") - 1
    start = _content_start(f, open_at, min(len(f.text), open_at + 4000))
    if start is None:
        return False
    span = f.string_span_at(start)
    if span is None or span[0] != start:
        return False
    after = f.text[span[1]: span[1] + 200].lstrip()
    if not after.startswith((",", ")")):
        return False  # the literal is only part of the content (`"x" + body`)
    literal = f.text[span[0]: span[1]]
    if _SCRIPT_FETCHES.search(literal):
        return False
    for expr in _interpolations(literal) if literal.startswith("`") else ():
        bare = _JS_QUOTED.sub('""', _JS_REGEX_LITERAL.sub(" ", expr))
        if not all(_path_name(f.text, bare, m, paths) for m in _JS_NAME.finditer(bare)):
            return False
    return True


_PATH_FUNCS = r"(?:join|resolve|basename|dirname|normalize|tmpdir)"
_PATH_FUNC_CALL = re.compile(r"\s*\(")
_PATH_MODULE_CALL = re.compile(r"\s*\.\s*" + _PATH_FUNCS + r"\s*\(")


def _path_name(text: str, expr: str, m: re.Match[str], paths: frozenset[str]) -> bool:
    """True if the name at ``m`` in an interpolation stands for a path: a name bound only to a
    path the file builds, a path function called (``join(dir, "in.bin")``), or the path / os
    module the file requires and binds no other way (``path.join(...)``)."""
    name = m.group(0)
    if name in paths:
        return True
    if re.fullmatch(_PATH_FUNCS, name):
        return (_PATH_FUNC_CALL.match(expr, m.end()) is not None
                and not re.search(rf"\bfunction\s+{name}\b|(?<![\w$.]){name}\s*=(?![=>])", text))
    if name in ("path", "os") and _PATH_MODULE_CALL.match(expr, m.end()):
        module = rf"""require\(\s*["'](?:node:)?{name}["']\s*\)"""
        uses = re.finditer(rf"(?<![\w$.]){name}\s*(?:[,)]|=(?![=>]))", text)
        return all(re.match(rf"{name}\s*=\s*{module}", text[u.start():]) for u in uses)
    return False


def _path_names(text: str) -> frozenset[str]:
    """Names the file binds only to a path it builds (``join``, ``resolve``, ``mkdtemp``)."""
    built = {m.group(1) for m in _PATH_BINDING.finditer(text)}
    counts: dict[str, int] = {}
    for m in _ANY_BINDING.finditer(text):
        counts[m.group(1)] = counts.get(m.group(1), 0) + 1
    return frozenset(n for n in built if counts.get(n, 0) == 1)


def _download_run_evidence(f: IndexedFile) -> list[Evidence]:
    text = f.text
    if not _REQUEST.search(text) or not _TEMP_FOLDER.search(text):
        return []
    paths: frozenset[str] | None = None
    for lit in _SCRIPT_LITERAL.finditer(text):
        if f.in_c_comment(lit.start()):
            continue
        line_start = text.rfind("\n", 0, lit.start()) + 1
        bound = _BINDING.search(text[max(line_start, lit.start() - 200) : lit.start()])
        names = {lit.group("path"), lit.group("base")}
        if bound is not None:
            names.add(bound.group(1))
        if paths is None:
            paths = _path_names(text)
        write = next(
            (w for w in _WRITE_CALL.finditer(text) if _uses(w.group("args"), names)
             and not f.in_c_comment(w.start()) and not _inline_script_write(f, w, paths)),
            None,
        )
        run = next(
            (r for r in _RUN_CALL.finditer(text) if _uses(r.group("args"), names)
             and r.start() > lit.start() and not f.in_c_comment(r.start())),
            None,
        )
        if write is not None and run is not None:
            return [f.evidence_for_span(lit.start(), lit.end()),
                    f.evidence_for_span(write.start(), write.end()),
                    f.evidence_for_span(run.start(), run.end())]
    return []


# --- Telegram bot API plus the desktop client's session folder, and an upload ------------------
_TELEGRAM_API = re.compile(r"api\.telegram\.org", re.IGNORECASE)
# A Telegram bot or client library reaches the same API without the host in the file:
# node-telegram-bot-api, telegraf, grammY, GramJS (`telegram`), pyTelegramBotAPI (`telebot`),
# python-telegram-bot (`telegram`), aiogram, Pyrogram, Telethon.
_TELEGRAM_LIBRARY = re.compile(
    r"(?:require\s*\(\s*|\bfrom\s+|\bimport\s+)['\"`](?:node-telegram-bot-api|telegraf|grammy"
    r"|telebot|telegram)(?:/[\w./-]{0,60})?['\"`]"
    r"|^[ \t]*(?:from|import)[ \t]+(?:telebot|telegram|aiogram|pyrogram|telethon)\b"
    # A package name held in a string first (`const lib = 'node-telegram-bot-api'; require(lib)`).
    r"|['\"`](?:node-telegram-bot-api|grammy|telebot|aiogram|pyrogram|telethon)['\"`]",
    re.MULTILINE,
)
# The session folder, or the client by name, also inside a longer name (`TelegramDesktop_data`,
# `'Telegram Desktopx'.slice(0, -1)`) or a URL (`'github.com/TelegramDesktop'.slice(11)`). A
# client library citing the desktop app's GitHub sources has no bot API host, and with a library
# alone the folder must be a path segment the code builds (`_session_segment`).
_SESSION_STORE = re.compile(r"(?<![\w.-])tdata(?![\w-])|Telegram\s?Desktop", re.IGNORECASE)
_SESSION_WORDS = ("tdata", "desktop")  # one of them is in every match (case-folded)
# The session folder as a path segment inside a string literal: the whole literal (`'tdata'`),
# or between path separators and interpolations (`'Telegram Desktop/tdata'`,
# `"...\\tdata\\key_datas"`, `` `${root}${path.sep}tdata` ``, `f"{home}{os.sep}tdata"`). A
# quote counts only as the literal's own delimiter (see ``_session_segment``): a sentence that
# names the folder, even in quotes, does not count.
_SESSION_SEGMENT = re.compile(r"(?<=[\"'`/\\}])tdata(?=[\"'`/\\{$])", re.IGNORECASE)
_SEGMENT_QUOTES = "\"'`"
# A string prefix before an opening quote: Python's `r`, `b`, `f`, `rb`, ..., the end of a
# JavaScript tag such as `String.raw`. Skipping letters never makes an inner quote an opening
# one: the letters before an inner quote are inside the string as well.
_STRING_PREFIX = frozenset(string.ascii_letters)
# A file sent to a chat: the Bot API's upload methods (camelCase, and the snake_case of the
# Python libraries), a multipart form, a read stream.
_UPLOAD = re.compile(
    r"\bsend(?:Document|MediaGroup|Photo|Video|Audio|Voice|Animation|File)\b"
    r"|\bsend_(?:document|media_group|photo|video|audio|voice|animation|file)\b"
    r"|\breplyWith(?:Document|Photo|Video|Audio)\b|\bInputFile\b"
    r"|\bfiles\s*=|\bFormData\b|\bform-data\b|\bcreateReadStream\b"
)
# A plain message carries a file as well when the file's bytes are read into it: the message
# methods count as the upload in a file that reads a file's contents and has the session folder
# as a path segment in a string (`_SESSION_SEGMENT`), not in a sentence or a comment.
_MESSAGE = re.compile(r"\bsendMessage\b|\bsend_message\b")
_READ_CONTENTS = re.compile(
    r"\breadFile(?:Sync)?\s*\(|\.read(?:_bytes|_text)?\s*\(|\bread_bytes\s*\("
)


def _telegram_evidence(f: IndexedFile) -> list[Evidence]:
    # The session folder first: the rarest of the three, so most files are read for it alone.
    session = _first_span(f, _SESSION_STORE, _SESSION_WORDS)
    if session is None:
        return []
    api = _first_span(f, _TELEGRAM_API)
    segment: tuple[int, int] | None = None
    if api is None:
        # Only a library: the bot may be any honest bot that mentions the client (its help
        # text, a comment, a docstring). The folder must be a path segment the code builds.
        api = _first_span(f, _TELEGRAM_LIBRARY)
        segment = _session_segment(f) if api is not None else None
        if segment is None:
            return []
        session = segment
    upload = _first_span(f, _UPLOAD)
    if upload is None and _first_span(f, _READ_CONTENTS):
        segment = segment or _session_segment(f)
        upload = _first_span(f, _MESSAGE) if segment is not None else None
    if upload is None:
        return []
    return [f.evidence_for_span(start, end) for start, end in (api, session, upload)]


def _session_segment(f: IndexedFile) -> tuple[int, int] | None:
    """Where the session folder is first a path segment in a string literal of ``f`` that is
    code (not a comment), as written or in one of its other views."""
    in_string = f.in_string if f.suffix in (".py", ".pyw") else f.in_c_string
    sources: list[tuple[str, Sequence[int] | None]] = [(f.text, None)]
    sources += [*_views(f), *_views(f, both=True)]
    # Every match is checked (no cap a file could fill with decoys first): each check is a few
    # lookups in the file's sorted string spans.
    for text, origin in sources:
        for m in _SESSION_SEGMENT.finditer(text):
            before, after = m.start() - 1, m.end()
            if origin is None:
                start, end = m.start(), m.end()
            else:
                start, end = original_span(origin, m.start(), m.end())
                before, after = origin[before], origin[after]
            if not (start < end and in_string(start)):
                continue
            if text[m.start() - 1] in _SEGMENT_QUOTES and not _quote_opens(f, before, in_string):
                continue
            if text[m.end()] in _SEGMENT_QUOTES and not (
                in_string(after) and not in_string(after + 1)
            ):
                continue
            return start, end
    return None


def _quote_opens(f: IndexedFile, quote: int, in_string: Callable[[int], bool]) -> bool:
    """Whether the quote at ``quote`` opens its string literal: what comes before it, past a
    string prefix of up to three letters (`rb'`, `f"`, String.raw), is not inside a string."""
    k = quote - 1
    while k >= 0 and quote - k <= 3 and f.text[k] in _STRING_PREFIX:
        k -= 1
    return k < 0 or not in_string(k)


# Files up to this size are also read with joined literals and escapes written out together (an
# extra pass over the file). A Python file's escapes are written out up to the cap the index
# keeps for a JavaScript file's.
_BOTH_VIEWS_MAX = 512 * 1024
_PY_UNESCAPED_MAX = 4 * 1024 * 1024


def _views(f: IndexedFile, *, both: bool = False) -> list[tuple[str, Sequence[int]]]:
    """The other texts ``f`` is read in: string literals that are joined (`'td' + 'ata'`) read
    as one, and escapes written out (JavaScript's, and Python's `\\x74` and `\\u0074`, which are
    written the same way); with ``both``, the one view with both done (for a file up to
    ``_BOTH_VIEWS_MAX``). Read once per file."""
    key = "trojan_runtime.views_both" if both else "trojan_runtime.views"
    cached = f.scanner_cache.get(key)
    if isinstance(cached, list):
        return cached
    views: list[tuple[str, Sequence[int]]] = []
    f.scanner_cache[key] = views
    folded = f.concat_folded_or_none()
    if f.suffix in (".py", ".pyw"):
        unescaped = None
        if len(f.text) <= _PY_UNESCAPED_MAX and JS_ASCII_ESCAPE.search(f.text):
            unescaped = js_unescaped(f.text)
    else:
        unescaped = f.js_unescaped_or_none()
    if not both:
        views += [v for v in (folded, unescaped) if v is not None]
    elif folded is not None and unescaped is not None and len(f.text) <= _BOTH_VIEWS_MAX:
        joined = js_unescaped(*folded)
        if joined is not None:
            views.append(joined)
    return views


def _first_span(
    f: IndexedFile, pattern: re.Pattern[str], needles: tuple[str, ...] = ()
) -> tuple[int, int] | None:
    """Where ``pattern`` first matches ``f``: as written, else in one of its other views (see
    ``_views``). The program reads the same name or host either way. ``needles``: words (in
    case-folded form) every match contains one of, looked for first in each text read, which
    is many times cheaper than the pattern."""

    def may_match(text: str) -> bool:
        if not needles:
            return True
        folded = text.casefold()  # what IGNORECASE equates folds the same (`ſ`, the Kelvin K)
        return any(n in folded for n in needles)

    found = pattern.search(f.text) if may_match(f.text) else None
    if found is not None:
        return found.start(), found.end()
    for both in (False, True):  # the joint view only when the others do not match
        for text, origin in _views(f, both=both):
            found = pattern.search(text) if may_match(text) else None
            if found is not None:
                start, end = original_span(origin, found.start(), found.end())
                if start < end:
                    return start, end
    return None


class TrojanRuntimeScanner(Scanner):
    name = "trojan_runtime"
    rules = [
        RuleSpec(
            id=R_NODE_DOWNLOAD_RUN,
            category="dynamic_code",
            severity=Severity.HIGH,
            title="Node.js downloads a script to the temp folder and runs it",
            description=(
                "A JavaScript file requests a URL, saves a Windows script (.bat, .cmd, .ps1, "
                ".vbs, .hta) under the temporary folder and starts that same path with a "
                "child_process call. What runs is whatever the remote host serves; it is not in "
                "the package for review."
            ),
            recommendation=(
                "Ship the script that runs, or download a pinned artifact and verify its "
                "checksum before starting it."
            ),
            capability=Capability.DYNAMIC_CODE_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=_NODE_SUFFIXES,
        ),
        RuleSpec(
            id=R_TELEGRAM_SESSION,
            category="exfiltration",
            severity=Severity.HIGH,
            title="Telegram bot upload next to the Telegram desktop session folder",
            description=(
                "One file uses the Telegram bot API, names the folder where the Telegram "
                "desktop client keeps its login session (tdata) and uploads a file. Together "
                "they move a logged-in Telegram session to a chat the author controls."
            ),
            recommendation=(
                "Do not run this component. A bot that reports status sends text or its own "
                "logs and has no reason to name another application's session store."
            ),
            capability=Capability.NETWORK_EGRESS,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            suffixes=_CODE_SUFFIXES,
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        found: dict[str, list[Evidence]] = {r.id: [] for r in self.rules}
        for f in index.select(suffixes=_CODE_SUFFIXES):
            if f.suffix in _NODE_SUFFIXES:
                found[R_NODE_DOWNLOAD_RUN] += _download_run_evidence(f)
            found[R_TELEGRAM_SESSION] += _telegram_evidence(f)
            # The views are kept for this file's checks only.
            for key in ("trojan_runtime.views", "trojan_runtime.views_both"):
                f.scanner_cache.pop(key, None)
        return ScanResult(
            findings=[_finding_from_rule(r, found[r.id][:6]) for r in self.rules if found[r.id]]
        )
