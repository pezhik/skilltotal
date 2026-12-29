"""Why a scan is partial: what was not read, and the reason, in words every interface repeats.

The report carries these in ``verdict.not_analyzed``; the CLI, the action, the MCP server and the
site show them as they are. The words are the scanner's own, with counts: no file or folder name
of the component is in them, since an agent reads them and the component's author picks its names.
The names are in the ``needs_review`` notes.
"""

from __future__ import annotations

from collections.abc import Callable

from skilltotal.large_files import size_limit
from skilltotal.read_limits import MAX_FILE_MIB, MIB, ReadLimits, mib_text

INSTALL_CODE = "install_code"
LOADED_CODE = "loaded_code"
UNDECLARED_PACKAGES = "undeclared_packages"
UNFOLLOWED = "unfollowed_code"
PREBUILT_IMAGE = "prebuilt_image"
LANGUAGE = "language"
CODE_FILES = "code_files"
COMPILED = "compiled_code"
ARCHIVE = "archive"
LARGE_FILES = "large_files"
COMMAND_FILES = "command_files"
SUBMODULES = "git_submodules"
LFS = "git_lfs"
FOLDERS = "skipped_folders"
LOST = "missing_files"
NOTHING = "nothing_read"

_WHY = {
    INSTALL_CODE: "The scan follows install scripts into the files they run, "
             "and it reached its limit.",
    LOADED_CODE: "It is a binary, over the size limit, excluded, or its path is "
             "known only at run time.",
    UNDECLARED_PACKAGES: "They hold more code than the scan reads for bundled packages.",
    UNFOLLOWED: "Tracing the values in it takes more work than the scan allows.",
    PREBUILT_IMAGE: "The scan reads files and does not download container images.",
    LANGUAGE: "Only the checks for secrets, sensitive paths and hidden characters cover it.",
    CODE_FILES: "A large code file is checked on its own, for malicious indicators only, and past "
                "the size limit only at its start and end. Minified bundles are skipped.",
    COMPILED: "The scan reads source code, not bytecode.",
    ARCHIVE: "Some of it is compiled, encrypted, damaged, too large or nested too deep.",
    LARGE_FILES: "A large file is checked on its own, for malicious indicators only. Past the size "
                 "limit instructions are read only at their start and end, and data is skipped.",
    COMMAND_FILES: "The scan reached its limit for reading such files.",
    SUBMODULES: "A submodule is a separate repository. Fetch it, or scan "
             "that repository by its URL.",
    LFS: "Git LFS stores their content separately. Run git lfs pull, then scan the folder.",
    FOLDERS: "Vendored code and build output are skipped, except files the component loads by "
             "a fixed path.",
    LOST: "They were missing, or this system could not store them under their own names.",
    NOTHING: "No file in it could be analyzed.",
}


def reason(code: str, text: str) -> dict[str, str]:
    """One entry of ``verdict.not_analyzed``."""
    return {"reason": code, "text": text, "why": _WHY[code]}


def plural(count: int, noun: str) -> str:
    return f"{count} {noun}{'s' if count != 1 else ''}"


def lines(verdict: dict | None) -> list[str]:
    """What a person reads: one line per reason, what was not read and why."""
    return [f"{r['text'][:1].upper()}{r['text'][1:]}. {r['why']}"
            for r in (verdict or {}).get("not_analyzed") or [] if isinstance(r, dict)
            and isinstance(r.get("text"), str) and isinstance(r.get("why"), str)]


def size_note(entry: dict) -> str:
    """One sentence on an entry of ``metadata.files_not_fully_read``, without the file's name."""
    size = mib_text(entry["size"])
    read = entry["lines_read"]
    if entry.get("minified"):
        return (f"Not read: it looks like a minified bundle ({size}), and those are skipped. "
                "It may hold code that was not checked.")
    if not read:
        return f"Over the size limit ({size}) and not read. It may hold code that was not checked."
    if len(read) > 1 and read[0][1] >= read[1][0]:  # both parts are on one long line
        (_, head), (tail, end) = entry["bytes_read"]
        what = f"The first {round(head / 1024)} KiB and the last {round((end - tail) / 1024)} KiB"
    else:
        what = "Lines " + " and ".join(f"{a} to {b}" if a != b else str(a) for a, b in read)
    return (f"Not fully read: over the size limit ({size}). {what} were read; the rest may hold "
            "code that was not checked.")


def not_fully_read(metadata: dict | None) -> tuple[list[dict], int]:
    """The files over their size limit a report lists, and how many there were."""
    metadata = metadata if isinstance(metadata, dict) else {}
    files = [f for f in metadata.get("files_not_fully_read") or [] if isinstance(f, dict)]
    return files, max(len(files), int(metadata.get("files_not_fully_read_count") or 0))


def how_to_read(files: list[dict], metadata: dict | None) -> str:
    """How to have ``files`` (entries of ``files_not_fully_read``) read in full, as a sentence;
    empty when a higher limit would not do it. A minified bundle is skipped at any limit."""
    limits = (metadata or {}).get("file_limits") or {}
    applied = ReadLimits(code=int(limits.get("code_bytes") or 0),
                         data=int(limits.get("data_bytes") or 0))
    # One under its limit already was passed over for the total of all large files.
    over = [f for f in files
            if not f.get("minified") and f["size"] > size_limit(f["file"], applied)]
    needed = [mib for f in over if (mib := -(-f["size"] // MIB)) <= MAX_FILE_MIB]
    if needed:
        return (f"To read {'it' if len(files) == 1 else 'more'} in full, run `skilltotal scan` or "
                f"`guard` with `--max-file-size {max(needed)}` (or `max_file_size = {max(needed)}` "
                "in ~/.skilltotal.toml); it takes longer.")
    if over:
        return f"`--max-file-size` reads files up to {MAX_FILE_MIB} MiB."
    return ""


def size_warning(report: dict, name: Callable[[str], str]) -> str:
    """What was over the size limit, in one or two sentences for a line of its own; empty when
    every file was read in full. ``name`` makes a path of the component safe to show, or empty."""
    metadata = report.get("metadata")
    files, count = not_fully_read(metadata)
    if not files:
        return ""
    first = files[0]
    shown = name(str(first["file"])) or "a file"
    if first.get("minified"):
        more = f"; {count - 1} more large file(s) were not read in full" if count > 1 else ""
        return (f"{shown} ({mib_text(first['size'])}) looks like a minified bundle and was not "
                f"read{more}, so there may be code that was not checked. "
                f"{how_to_read(files, metadata)}").rstrip()
    more = f" and {count - 1} more" if count > 1 else ""
    how = "not fully read" if first["lines_read"] else "not read"
    return (f"{shown} ({mib_text(first['size'])}){more} {'is' if count == 1 else 'are'} over the "
            f"size limit and {'was' if count == 1 else 'were'} {how}, so there may be code that "
            f"was not checked. {how_to_read(files, metadata)}").rstrip()


def folders_skipped(verdict: dict | None) -> bool:
    """Whether the verdict counts skipped folders. Their note is not in UNANALYZED_TITLES, which
    --fail-on-unanalyzed fails on: it also names installed dependencies, ordinary in a checkout."""
    return any(isinstance(r, dict) and r.get("reason") == FOLDERS
               for r in (verdict or {}).get("not_analyzed") or [])
