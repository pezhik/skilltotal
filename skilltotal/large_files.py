"""The files the walk leaves out for their size, read apart from the rest of the component.

The scan of a component stops at bounds its files share: matches per rule, mentions followed. So a
file too large for the walk (over ``MAX_FILE_BYTES``) never joins the others, where it could use
such a bound up and hide what is in them. It is read here, whole up to its limit
(``skilltotal.read_limits``) or at both ends (``skilltotal.file_parts``), and the engine checks each
one on its own and adds what it finds (``engine._scan_large``). What a large file and another file
do only together is not seen.
"""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass, field
from pathlib import Path

from skilltotal.file_index import (
    _MINIFIABLE_SUFFIXES,
    FileIndex,
    IndexedFile,
    _is_minified,
    _sniffed_text,
    is_instruction_path,
    is_skilltotal_output,
)
from skilltotal.file_parts import (
    MAX_CANDIDATES,
    MAX_CUT_FILES,
    MAX_PART_BYTES,
    MAX_STATE_BYTES,
    MAX_STREAMED_BYTES,
    Cut,
    part_size,
    read_parts,
    without_padding,
)
from skilltotal.read_limits import DATA_SUFFIXES, DEFAULT_LIMITS, PARTS_SUFFIXES, ReadLimits


@dataclass(frozen=True)
class LargeFiles:
    """What was read of the files the walk left out for their size."""

    files: list[IndexedFile] = field(default_factory=list)
    partial: dict[str, Cut] = field(default_factory=dict)  # those of ``files`` read at both ends
    unread: list[str] = field(default_factory=list)


def read_apart(
    root: Path, paths: Collection[str], limits: ReadLimits, *, runs: Collection[str] = (),
    installs: Collection[str] = (), entry_cap: int = 0, ends_only: Collection[str] = (),
    run_as: dict[str, str] | None = None,
) -> LargeFiles:
    """The files ``paths`` (relative to ``root``), read whole or at both ends. What the component
    runs (``runs``, of them ``installs`` at install time) comes first, is read whatever its shape
    and whole up to ``entry_cap``. Files in ``ends_only`` are never read whole. ``run_as`` gives
    the suffix of the language a file is started in when its name says another."""
    files: list[IndexedFile] = []
    unread: list[str] = []
    oversized: dict[str, tuple[Path, int]] = {}
    left = limits.large_total
    for relpath in sorted(paths, key=lambda p: (p not in installs, p not in runs, p)):
        path, running = root / relpath, relpath in runs
        try:
            size = path.stat().st_size
        except OSError:
            unread.append(relpath)
            continue
        limit = 0 if relpath in ends_only else entry_cap if running else size_limit(relpath, limits)
        if size <= min(limit, left) and (running or not reads_like_bundle(path, size)):
            read, _why = FileIndex.read_file(root, relpath, keep_minified=True, max_bytes=size)
            if read is None or (not running and is_skilltotal_output(read.text)):
                unread.append(relpath)
            else:
                files.append(read)
                left -= size
        elif running or _read_at_both_ends(path, relpath):
            oversized[relpath] = (path, size)
        else:
            unread.append(relpath)
    ends, partial, not_read = _parts_of(oversized, installs, runs, run_as)
    return LargeFiles(sorted([*files, *ends], key=lambda f: f.relpath), partial,
                      sorted([*unread, *not_read]))


def size_limit(relpath: str, limits: ReadLimits = DEFAULT_LIMITS) -> int:
    """The most bytes a file may have to be read whole. Instructions cost what code does."""
    data = Path(relpath).suffix.lower() in DATA_SUFFIXES and not is_instruction_path(relpath)
    return limits.data if data else limits.code


def _read_at_both_ends(path: Path, relpath: str) -> bool:
    """Whether a file over its limit holds code or instructions, by its name or its first line."""
    if path.suffix.lower() in PARTS_SUFFIXES or is_instruction_path(relpath):
        return True
    if path.suffix:
        return False
    try:
        with path.open("rb") as handle:
            return handle.read(2) == b"#!"
    except OSError:
        return False


def _parts_of(
    oversized: dict[str, tuple[Path, int]], always: Collection[str], keep: Collection[str],
    run_as: dict[str, str] | None = None,
) -> tuple[list[IndexedFile], dict[str, Cut], list[str]]:
    """Both ends of each file of ``oversized`` (relative path -> path and size): the files, where
    each was cut, and the ones not read. What runs at install time comes first, then the entry
    points; a bundle is left alone like one under the limit, unless it is one of those."""
    run_as = run_as or {}
    order = sorted(oversized, key=lambda p: (p not in always, p not in keep, p))
    chosen: list[tuple[str, bool, bool]] = []
    left = order[MAX_CANDIDATES:]
    streamed = lexed = 0
    for relpath in order[:MAX_CANDIDATES]:
        path, size = oversized[relpath]
        bundle = relpath not in always and relpath not in keep and reads_like_bundle(path, size)
        if bundle or len(chosen) == MAX_CUT_FILES:
            left.append(relpath)
            continue
        tail = streamed + size <= MAX_STREAMED_BYTES
        streamed += size if tail else 0
        state = tail and lexed + size <= MAX_STATE_BYTES
        lexed += size if state else 0
        chosen.append((relpath, tail, state))
    files: list[IndexedFile] = []
    partial: dict[str, Cut] = {}
    for relpath, tail, state in chosen:
        path, size = oversized[relpath]
        try:
            text, cut = read_parts(path, size, part_size(len(chosen)), tail=tail,
                                   state=state, run_as=run_as.get(relpath))
        except OSError:
            text = None
        if text is None:
            left.append(relpath)
            continue
        files.append(IndexedFile(path=path, relpath=relpath, text=text,
                                 _line_starts=FileIndex._compute_line_starts(text)))
        partial[relpath] = cut
    return files, partial, left


def reads_like_bundle(path: Path, size: int) -> bool:
    """Whether a large file is passed over as a minified bundle: both its ends must read like one,
    also once what pads a file is taken out."""
    if path.suffix.lower() not in _MINIFIABLE_SUFFIXES:
        return False
    try:
        with path.open("rb") as handle:
            head = handle.read(MAX_PART_BYTES)
            handle.seek(max(0, size - MAX_PART_BYTES))
            tail = handle.read(MAX_PART_BYTES)
    except OSError:
        return True  # cannot be read either way
    texts = [_sniffed_text(path.name, raw) or "" for raw in (head, tail)]
    if not _is_minified(path.name, "\n".join(texts)):
        return False
    return _is_minified(path.name, "\n".join(without_padding(t) for t in texts))
