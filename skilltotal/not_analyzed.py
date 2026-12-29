"""Why a scan is partial: what was not read, and the reason, in words every interface repeats.

The report carries these in ``verdict.not_analyzed``; the CLI, the action, the MCP server and the
site show them as they are. The words are the scanner's own, with counts: no file or folder name
of the component is in them, since an agent reads them and the component's author picks its names.
The names are in the ``needs_review`` notes.
"""

from __future__ import annotations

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
    CODE_FILES: "Files over the size limit and minified bundles are skipped.",
    COMPILED: "The scan reads source code, not bytecode.",
    ARCHIVE: "Some of it is compiled, encrypted, damaged, too large or nested too deep.",
    LARGE_FILES: "Files over the size limit are skipped.",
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


def folders_skipped(verdict: dict | None) -> bool:
    """Whether the verdict counts skipped folders. Their note is not in UNANALYZED_TITLES, which
    --fail-on-unanalyzed fails on: it also names installed dependencies, ordinary in a checkout."""
    return any(isinstance(r, dict) and r.get("reason") == FOLDERS
               for r in (verdict or {}).get("not_analyzed") or [])
