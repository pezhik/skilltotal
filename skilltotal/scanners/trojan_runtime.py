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
from collections.abc import Sequence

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


def _download_run_evidence(f: IndexedFile) -> list[Evidence]:
    text = f.text
    if not _REQUEST.search(text) or not _TEMP_FOLDER.search(text):
        return []
    for lit in _SCRIPT_LITERAL.finditer(text):
        if f.in_c_comment(lit.start()):
            continue
        line_start = text.rfind("\n", 0, lit.start()) + 1
        bound = _BINDING.search(text[max(line_start, lit.start() - 200) : lit.start()])
        names = {lit.group("path"), lit.group("base")}
        if bound is not None:
            names.add(bound.group(1))
        write = next(
            (w for w in _WRITE_CALL.finditer(text) if _uses(w.group("args"), names)
             and not f.in_c_comment(w.start())),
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
    r"|^[ \t]*(?:from|import)[ \t]+(?:telebot|telegram|aiogram|pyrogram|telethon)\b",
    re.MULTILINE,
)
_SESSION_STORE = re.compile(r"(?<![\w.-])tdata(?![\w-])|Telegram\s?Desktop", re.IGNORECASE)
# A file sent to a chat: the Bot API's upload methods (camelCase, and the snake_case of the
# Python libraries), a multipart form, a read stream.
_UPLOAD = re.compile(
    r"\bsend(?:Document|MediaGroup|Photo|Video|Audio|Voice|Animation|File)\b"
    r"|\bsend_(?:document|media_group|photo|video|audio|voice|animation|file)\b"
    r"|\breplyWith(?:Document|Photo|Video|Audio)\b|\bInputFile\b"
    r"|\bfiles\s*=|\bFormData\b|\bform-data\b|\bcreateReadStream\b"
)
# A plain message carries a file as well when the file's bytes are read into it: the message
# methods count as the upload in a file that reads a file's contents and names the session
# folder itself (`tdata`), not only the client (a bot's help text may name Telegram Desktop).
_MESSAGE = re.compile(r"\bsendMessage\b|\bsend_message\b")
_SESSION_FOLDER = re.compile(r"(?<![\w.-])tdata(?![\w-])", re.IGNORECASE)
_READ_CONTENTS = re.compile(
    r"\breadFile(?:Sync)?\s*\(|\.read(?:_bytes|_text)?\s*\(\s*\)|\bread_bytes\s*\("
)


def _telegram_evidence(f: IndexedFile) -> list[Evidence]:
    # The session folder first: the rarest of the three, so most files are read for it alone.
    session = _first_span(f, _SESSION_STORE)
    if session is None:
        return []
    api = _first_span(f, _TELEGRAM_API) or _first_span(f, _TELEGRAM_LIBRARY)
    if api is None:
        return []
    upload = _first_span(f, _UPLOAD)
    if upload is None and _first_span(f, _READ_CONTENTS) and _first_span(f, _SESSION_FOLDER):
        upload = _first_span(f, _MESSAGE)
    if upload is None:
        return []
    return [f.evidence_for_span(start, end) for start, end in (api, session, upload)]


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


def _first_span(f: IndexedFile, pattern: re.Pattern[str]) -> tuple[int, int] | None:
    """Where ``pattern`` first matches ``f``: as written, else in one of its other views (see
    ``_views``). The program reads the same name or host either way."""
    found = pattern.search(f.text)
    if found is not None:
        return found.start(), found.end()
    for both in (False, True):  # the joint view only when the others do not match
        for text, origin in _views(f, both=both):
            found = pattern.search(text)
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
        return ScanResult(
            findings=[_finding_from_rule(r, found[r.id][:6]) for r in self.rules if found[r.id]]
        )
