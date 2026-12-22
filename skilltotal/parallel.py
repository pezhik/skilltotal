"""Scanners run side by side in worker processes, results in the usual order.

Every scanner is a function of the file index alone, so on a large component they can run at
once, each in a process of its own. The index goes to each worker once; the results come back
and are used in SCANNERS order, so the report is the same, byte for byte, as a scan in one
process. Nothing about detection changes here.

Processes are opt-in: only an entry point that is safe to re-import turns them on (the CLI does,
in ``main``). A library caller gets one process unless it asks, since starting workers re-imports
the caller's main module, and an unguarded script would run itself again in each worker. A small
component (the common case, and most hook checks) is scanned in this process whatever the
setting: workers cost more to start than its scan takes. Any failure to use processes (a sandbox
that forbids them, a worker that dies) falls back to this process: a slower scan, never a
different one. An error raised by a scanner itself is raised as it would be without workers.
"""

from __future__ import annotations

import multiprocessing
import multiprocessing.spawn
import os
import sys
from collections.abc import Callable, Sequence
from concurrent.futures import ProcessPoolExecutor, as_completed
from concurrent.futures.process import BrokenProcessPool
from pickle import PicklingError  # nosec B403 - only our own index is sent, to our own workers
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from skilltotal.file_index import FileIndex
    from skilltotal.scanners.base import Scanner, ScanResult

# The setting that fixes the number of worker processes (1 = none).
WORKERS_ENV = "SKILLTOTAL_WORKERS"
MAX_DEFAULT_WORKERS = 4
# Below these, workers cost more to start than they save.
MIN_FILES = 200
MIN_BYTES = 4 * 1024 * 1024
# The slowest scanners start first, so the longest one is never left to run alone at the end.
_SLOWEST_FIRST = ("prompt_surface", "python_ast", "secrets", "mcp", "agent_config",
                  "sensitive_paths", "scoped_identity", "oauth_auth")

_enabled = False


def enable() -> None:
    """Let this process use workers (for entry points whose main module is guarded)."""
    global _enabled
    _enabled = True


def worker_count() -> int:
    raw = os.environ.get(WORKERS_ENV, "").strip()
    if raw:
        try:
            return max(1, int(raw))
        except ValueError:
            return 1
    if not _enabled:
        return 1
    return max(1, min(MAX_DEFAULT_WORKERS, os.cpu_count() or 1))


def run_scanners(
    index: FileIndex, scanners: Sequence[Scanner],
    progress: Callable[[int], None] | None = None,
) -> list[ScanResult]:
    """Each scanner's result for ``index``, in ``scanners`` order. ``progress(n)`` is called as
    the n-th scanner finishes."""
    workers = min(worker_count(), len(scanners))
    size = sum(len(f.text) for f in index.files)
    if (workers > 1 and (len(index.files) >= MIN_FILES or size >= MIN_BYTES)
            and not multiprocessing.current_process().daemon and _workers_import_safely()):
        try:
            return _in_workers(index, scanners, workers, progress)
        except (BrokenProcessPool, OSError, PicklingError, RuntimeError):
            pass  # no workers to be had: the same scan, here
    results = []
    for number, scanner in enumerate(scanners, 1):
        if progress is not None:
            progress(number)
        results.append(scanner.scan(index))
    return results


def _workers_import_safely() -> bool:
    """Whether a worker can be kept from importing a file of the current folder.

    multiprocessing starts a worker as ``python -c "from multiprocessing.spawn import ..."``, and
    ``-c`` puts the current folder first on ``sys.path``: with a component as that folder
    (``cd repo && skilltotal scan .``), its own ``multiprocessing.py`` would run. Python 3.11+
    leaves the folder out when told so (_SAFE_PATH in _in_workers, or this process's own -P or -I,
    which a worker inherits). An older one cannot be told, nor one that ignores the environment:
    the scan then runs in this process.
    """
    if sys.version_info < (3, 11):
        return False
    return bool(sys.flags.safe_path) or not sys.flags.ignore_environment


_SAFE_PATH = "PYTHONSAFEPATH"


def _in_workers(
    index: FileIndex, scanners: Sequence[Scanner], workers: int,
    progress: Callable[[int], None] | None,
) -> list[ScanResult]:
    names = [s.name for s in scanners]
    order = sorted(range(len(scanners)), key=lambda i: (
        _SLOWEST_FIRST.index(names[i]) if names[i] in _SLOWEST_FIRST else len(_SLOWEST_FIRST), i))
    results: list[ScanResult | None] = [None] * len(scanners)
    context = multiprocessing.get_context("spawn")
    # The interpreter workers start with is a process-wide setting: put back what was there.
    previous = multiprocessing.spawn.get_executable()
    windowless = _windowless_python()
    if windowless is not None:
        context.set_executable(windowless)
    # In a virtual environment the base interpreter has to be told which one it stands in for,
    # as multiprocessing tells it when it picks the interpreter itself: otherwise a worker never
    # runs the environment's site setup and cannot import an engine installed there in editable
    # mode. The variable is the process's own for the life of the pool, then put back.
    launcher = os.environ.get(_VENV_LAUNCHER)
    stands_in = windowless is not None and sys.prefix != sys.base_prefix
    safe_path = os.environ.get(_SAFE_PATH)
    os.environ[_SAFE_PATH] = "1"  # see _workers_import_safely; put back with the rest
    if stands_in:
        os.environ[_VENV_LAUNCHER] = sys.executable
    try:
        if not _workers_start(context):
            raise RuntimeError("a worker process does not start here")
        with ProcessPoolExecutor(max_workers=workers, mp_context=context,
                                 initializer=_receive_index, initargs=(index, names)) as pool:
            futures = {pool.submit(_scan_one, i): i for i in order}
            for done, future in enumerate(as_completed(futures), 1):
                if progress is not None:
                    progress(done)
                results[futures[future]] = future.result()
    finally:
        if safe_path is None:
            os.environ.pop(_SAFE_PATH, None)
        else:
            os.environ[_SAFE_PATH] = safe_path
        if stands_in:
            if launcher is None:
                os.environ.pop(_VENV_LAUNCHER, None)
            else:
                os.environ[_VENV_LAUNCHER] = launcher
        if windowless is not None:
            context.set_executable(previous)
    return results  # type: ignore[return-value]


_VENV_LAUNCHER = "__PYVENV_LAUNCHER__"
# How long one worker may take to start and import this module before the scan goes on without.
_START_SECONDS = 30
# Whether workers start, by interpreter: asked once per process, not once per scan.
_starts: dict[str, bool] = {}


def _ready() -> None:
    """What the trial worker runs: getting here means it started and imported the engine."""


def _workers_start(
    context: multiprocessing.context.BaseContext,
    target: Callable[..., object] = _ready, args: tuple[object, ...] = (),
) -> bool:
    """True when one trial worker starts, imports the engine and exits cleanly.

    The pool hands every worker the whole file index while it starts. A worker that dies before
    reading it (it cannot import the engine, or something on the machine stops it) leaves the
    parent writing megabytes into a pipe nobody reads, forever: no error to fall back on. The
    trial is sent almost nothing, so its failure is seen, and the scan runs in this process.
    """
    key = f"{multiprocessing.spawn.get_executable()}|{os.environ.get(_VENV_LAUNCHER, '')}"
    if target is _ready and key in _starts:
        return _starts[key]
    trial = context.Process(target=target, args=args, daemon=True)  # type: ignore[attr-defined]
    try:
        trial.start()
        trial.join(_START_SECONDS)
        if trial.is_alive():
            trial.kill()
            trial.join()
        started = trial.exitcode == 0
    except (OSError, PicklingError, RuntimeError):
        started = False
    if target is _ready:
        _starts[key] = started
    return started


def _windowless_python() -> str | None:
    """On Windows, the interpreter without a console (pythonw.exe) next to this one, if any.

    multiprocessing starts console-program workers with no console flags, so a scan run from a
    process without a console (a background job, an agent's shell, the plugin's check) gives each
    worker a console window of its own, flashing on the screen. pythonw never opens one. The base
    interpreter is used, as multiprocessing itself does in a venv; workers get the caller's
    sys.path from multiprocessing, and they write nothing to stdout or stderr.
    """
    if os.name != "nt":
        return None
    base = getattr(sys, "_base_executable", "") or sys.executable
    candidate = os.path.join(os.path.dirname(base), "pythonw.exe")
    return candidate if os.path.isfile(candidate) else None


# --- In the worker -------------------------------------------------------------------------------

_index: FileIndex | None = None
_names: list[str] = []


def _receive_index(index: FileIndex, names: list[str]) -> None:
    global _index, _names
    _index, _names = index, names


def _scan_one(position: int) -> ScanResult:
    from skilltotal.scanners import SCANNERS

    scanner = next(s for s in SCANNERS if s.name == _names[position])
    assert _index is not None  # nosec B101 - set by the pool's initializer before any task
    return scanner.scan(_index)
