"""Checks the Claude Code hook can stop waiting for: they finish on their own, and keep the verdict.

The hook gives the checks of one command a limited time. A large package can take minutes to scan,
and a scan killed at that limit was lost: every retry downloaded the package again and ran out of
time again, so it could never be installed unattended. So a check runs in processes of its own,
which outlive the hook:

* the supervisor, which the hook starts detached, runs the scan for at most ``CEILING_S`` seconds.
  When the hook has stopped waiting, it records the verdict in the hook's cache itself, under the
  same key and with the same trimmed entry the hook would have kept, so the same command run again
  is answered from there. A check that fails, or that the ceiling stops, records nothing. It also
  watches the hook: one that went away without a word (the person pressed Esc, Claude Code's
  timeout killed it) leaves its check to the supervisor, which keeps it going as one of the
  background checks, or stops it when there are as many of those as allowed;
* the scan, the supervisor's child, fetches the component, says how much text it is about to read
  as soon as it knows, and writes its report. The hook waits for it while that size says it can
  finish in the time left, and not a moment longer.

Both run in an empty directory, never in the agent's project (the scan with the check's own
directory as its TMP), and neither holds the hook's stdin, stdout or stderr: the plugin reads the
hook's answer with ``$(...)``, which waits until every holder of that pipe has closed it.

Their command-line flags are hidden but not secret: a prompt-injected agent can run them too. So
each works only on a check directory the hook made (named ``skilltotal_hook_*``, directly in the
temp directory, a directory of this user's) whose scan.json carries the one-time secret the hook
handed the process in its environment, and every other path it writes to or removes comes from the
hook's own settings, never from a file in that directory. They and the hook talk only through
files in the check's directory:

    cwd/          the empty directory both processes run in
    scan.json     what to scan, the hook's process id, the ceiling, the check's secret, and what
                  to record the verdict under (written by the hook before it starts the check)
    size          how much text the scan is about to read, in megabytes (written by the scan as
                  soon as it knows; the hook stops waiting at once when that says the scan cannot
                  finish in the time left)
    report.json   the report (written by the scan)
    abort         asks the supervisor to stop the scan and record nothing
    done          created exclusively by whichever of the hook and the supervisor is done with the
                  check first; the other one is the last, and removes the directory

A marker per cache key under the cache directory names the supervisor of the check of that
artifact from the moment it starts, so one artifact is never checked twice at once and no more than
``MAX_BACKGROUND`` checks go on without a hook (see :class:`Pending`).

More than one process writes the verdict cache: hooks for commands the agent runs in parallel, and
checks that finish after their hook. Each write reads the file, adds an entry and writes the file
back, so every write holds the operating system's lock on a lock file for that time
(:func:`file_lock`), and the file is replaced in one step, so a reader never sees half of it.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import secrets
import shutil
import signal
import stat
import subprocess  # nosec B404 - runs this same CLI with fixed arguments
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from skilltotal.collector import TreeSize

# A check stops after this long, wherever it is, and records nothing.
CEILING_S = 20 * 60
# The environment variable through which the hook hands its check's processes the check's
# one-time secret (an environment, unlike a command line, is not shown in process lists).
SECRET_ENV = "SKILLTOTAL_HOOK_CHECK"  # nosec B105 - the variable's name, not a secret
# What the name of a check's directory starts with.
_CHECK_PREFIX = "skilltotal_hook_"
# Checks that may go on without a hook at once; past that, a check is stopped instead.
MAX_BACKGROUND = 2
# How often the waiting hook looks at its check.
_POLL_S = 0.1
# How long the hook may still spend on a check once its wait is over: handing it over or stopping
# it, reading its report, keeping its verdict. Claude Code lets the command run when the hook
# outlives the hook's timeout, so every wait on that path ends by the budget plus this.
GRACE_S = 5.0
# The settings that send a check to a registry mirror, with its token (see collector).
MIRROR_SETTINGS = ("SKILLTOTAL_NPM_REGISTRY", "SKILLTOTAL_PYPI_INDEX", "SKILLTOTAL_REGISTRY_TOKEN")
# Windows process creation flags (subprocess has them only on Windows).
_DETACHED_PROCESS = 0x00000008
_CREATE_NEW_PROCESS_GROUP = 0x00000200
_CREATE_NO_WINDOW = 0x08000000

# How long a scan takes once it knows its size: seconds ~ _SCAN_FIXED_S + _SCAN_S_PER_MB * MB, the
# megabytes of readable text it reports (``tree_size``, whole megabytes). Measured on 2026-10-13 on
# an Intel i7-3770 (4 cores) with Windows 11 and Python 3.14, with the scan's worker processes on
# (``skilltotal.parallel``, as the check runs them), on 16 packages, 5 of them twice: seconds from
# the size report to the report, and seconds to fetch and extract the package before it.
#
#     package                      readable MB   after the size, s   fetch, s
#     npm express 5.3.0                   0.07        0.6 /   0.5      0.4
#     pypi requests 2.34.2                0.22        1.8              0.1
#     pypi fastapi 0.143.0                0.83        6.7 /   6.1      0.2
#     npm lodash 4.18.1                   1.35        5.6              2.8
#     npm typescript 7.0.2                2.38        8.8              1.5
#     pypi botocore 1.43.111              5.64       16.3              6.7
#     npm zod 4.6.6                       5.86       17.6 /  17.9      2.4
#     npm react-dom 19.3.0                7.69       20.0              0.5
#     pypi openai 3.29.0                  7.95       21.7 /  20.8      4.4
#     npm @anthropic-ai/sdk 0.133.0      12.68       27.7              6.9
#     npm openai 7.32.0                  20.13       38.8             10.6
#     pypi django 6.1.2                  22.57       54.4 /  56.3     10.6
#     pypi sympy 1.14.0                  25.57       93.1              3.7
#     pypi transformers 5.19.0           48.10      126.1              6.5
#     npm aws-sdk 2.1693.0               69.38      185.5              8.4
#     npm next 16.4.0                   135.16      319.2             24.9
#
# A wait cut short by an estimate that is too high only sends a check to the background a little
# early; one that is too low holds the agent until the deadline for a check that goes there
# anyway. So the line below lies above every run, with the size in whole megabytes as the hook
# reads it: 1.2 to 2.2 times the actual time of the runs that took over 5 s, 1.7 times at the
# median. The margin is for an agent's machine, where other work shares the CPU with the workers
# (the same packages took two to three times as long in one process on a busy CPU on 2026-10-11).
_SCAN_FIXED_S = 6.0
_SCAN_S_PER_MB = 4.0


def scan_seconds(readable_mb: float) -> float:
    """About how long a scan still takes once it knows it holds ``readable_mb`` MB of text."""
    return _SCAN_FIXED_S + _SCAN_S_PER_MB * readable_mb


def detached(os_name: str = os.name) -> dict[str, Any]:
    """Popen options that let a check outlive the hook and a kill of the hook's process group.

    On Windows: no console (closing the hook's console misses it) and a process group of its own
    (Ctrl+C and Ctrl+Break sent to the hook's group miss it); no window either. On POSIX: a session
    of its own, so neither a kill of the hook's process group nor a hang-up reaches it.
    """
    if os_name == "nt":
        return {"creationflags": _DETACHED_PROCESS | _CREATE_NEW_PROCESS_GROUP | _CREATE_NO_WINDOW}
    return {"start_new_session": True}


def _own_group(os_name: str = os.name) -> dict[str, Any]:
    """Popen options for the scan the supervisor starts. On POSIX, a process group of its own, so
    the ceiling stops it together with anything it started (a git clone). On Windows, a console of
    its own without a window: the supervisor has none to hand down, and a console program started
    without one gets a new, visible console window."""
    return {"creationflags": _CREATE_NO_WINDOW} if os_name == "nt" else {"start_new_session": True}


def _interpreter(os_name: str = os.name) -> tuple[str, dict[str, str]]:
    """This Python, and what the environment must add for the process to be this Python.

    In a venv on Windows (pipx installs there) ``sys.executable`` is a launcher that runs the base
    interpreter as a child process. For as long as that child runs, the launcher holds its working
    directory, which a check removes when it is done, and owns its process id, which a marker
    names; and a detached launcher starts its child with a visible console window. So, as
    multiprocessing does, the base interpreter is started directly and told which venv it is for.
    """
    base = getattr(sys, "_base_executable", "") or sys.executable
    if os_name == "nt" and os.path.normcase(base) != os.path.normcase(sys.executable):
        return base, {"__PYVENV_LAUNCHER__": sys.executable}
    return sys.executable, {}


def _spawn(argv: list[str], **options: Any) -> subprocess.Popen:
    """Start a process that holds none of the caller's handles: its stdin, stdout and stderr are
    the null device, and no other descriptor is inherited."""
    return subprocess.Popen(  # nosec B603 - sys.executable with fixed arguments, no shell
        argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        close_fds=True, **options,
    )


def _role_argv(role: str, tmp: str) -> list[str]:
    """The command line of one of a check's processes: this CLI, on the check's directory.

    ``python -m`` puts its working directory first on ``sys.path``; that directory is the check's
    empty one, and ``-P`` (3.11+) keeps it off ``sys.path`` as well.
    """
    safe_path = ["-P"] if sys.version_info >= (3, 11) else []
    python = _interpreter()[0]
    return [python, *safe_path, "-m", "skilltotal", "hook", "claude-code", f"--{role}", tmp]


def pid_alive(pid: int) -> bool:
    """Whether process ``pid`` is still running."""
    if pid <= 0:
        return False
    if os.name == "nt":
        return _windows_pid_alive(pid)
    try:
        os.kill(pid, 0)  # signal 0 only asks; never on Windows, where it ends the process
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # someone else's process
    except OSError:
        return False
    return True


_SYNCHRONIZE = 0x00100000
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_ERROR_ACCESS_DENIED = 5
_WAIT_TIMEOUT = 0x102


def _kernel32() -> Any:
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    times = ctypes.POINTER(wintypes.FILETIME)
    kernel32.GetProcessTimes.argtypes = (wintypes.HANDLE, times, times, times, times)
    kernel32.GetProcessTimes.restype = wintypes.BOOL
    kernel32.CreateJobObjectW.argtypes = (wintypes.LPVOID, wintypes.LPCWSTR)
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.SetInformationJobObject.argtypes = (wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID,
                                                 wintypes.DWORD)
    kernel32.SetInformationJobObject.restype = wintypes.BOOL
    kernel32.AssignProcessToJobObject.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
    kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    kernel32.TerminateJobObject.argtypes = (wintypes.HANDLE, wintypes.UINT)
    kernel32.TerminateJobObject.restype = wintypes.BOOL
    return kernel32


def _windows_pid_alive(pid: int) -> bool:
    import ctypes

    kernel32 = _kernel32()
    handle = kernel32.OpenProcess(_SYNCHRONIZE, False, pid)
    if not handle:
        # No such process, unless it exists and is not this user's to open.
        return ctypes.get_last_error() == _ERROR_ACCESS_DENIED  # type: ignore[attr-defined]
    try:
        return kernel32.WaitForSingleObject(handle, 0) == _WAIT_TIMEOUT
    finally:
        kernel32.CloseHandle(handle)


def _created(kernel32: Any, handle: Any) -> int | None:
    """When the process behind ``handle`` started, in 100-ns ticks; None when Windows won't say."""
    import ctypes
    from ctypes import wintypes

    created, ended, kernel, user = (wintypes.FILETIME() for _ in range(4))
    if not kernel32.GetProcessTimes(handle, ctypes.byref(created), ctypes.byref(ended),
                                    ctypes.byref(kernel), ctypes.byref(user)):
        return None
    return (created.dwHighDateTime << 32) | created.dwLowDateTime


class _HookWatch:
    """The hook that started this check, watched in a way a reused process id cannot fool.

    On POSIX this process is the hook's child: the hook is gone once this process's parent is no
    longer the hook. On Windows a handle opened on the hook keeps the hook's id from being reused
    while it is open, and a process that started after this one cannot be the hook that started
    it, so a handle on a process that already reused the id is not kept.
    """

    def __init__(self, pid: int) -> None:
        self.pid = pid
        self._handle = None
        if os.name == "nt" and pid > 0:
            kernel32 = _kernel32()
            handle = kernel32.OpenProcess(_SYNCHRONIZE | _PROCESS_QUERY_LIMITED_INFORMATION,
                                          False, pid)
            if handle:
                hook, me = _created(kernel32, handle), _created(kernel32,
                                                                kernel32.GetCurrentProcess())
                if hook is not None and me is not None and hook < me:
                    self._handle = handle
                else:
                    kernel32.CloseHandle(handle)

    def gone(self) -> bool:
        if os.name != "nt":
            return os.getppid() != self.pid
        if self._handle is None:
            return True
        return _kernel32().WaitForSingleObject(self._handle, 0) != _WAIT_TIMEOUT


def _watch_hook(pid: int) -> _HookWatch:
    return _HookWatch(pid)


def claim(path: Path) -> bool:
    """Create ``path`` exclusively: True for the first one to get there, False after that."""
    try:
        os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    except FileExistsError:
        return False
    return True


def _left(deadline: float | None, default: float) -> float:
    """Seconds to ``deadline`` (a ``time.monotonic()``), never below 0; ``default`` with none."""
    return default if deadline is None else max(0.0, deadline - time.monotonic())


def remove_tree(path: str | Path, deadline: float | None = None) -> None:
    """Remove a check's directory. On Windows a scan stopped a moment ago may still hold a file
    open while it goes, so a removal that left something behind is tried again, for 5 seconds or
    until ``deadline``. Read-only entries go too (see ``_writable``)."""
    end = time.monotonic() + _left(deadline, 5.0)
    root = os.path.abspath(path)

    def retry(func: Callable[[str], object], entry: str, _error: object) -> None:
        _writable(root, entry, func)

    while True:
        if sys.version_info >= (3, 12):
            shutil.rmtree(path, onexc=retry)
        else:
            shutil.rmtree(path, onerror=retry)
        if not os.path.exists(path) or time.monotonic() >= end:
            return
        time.sleep(0.2)


def _writable(root: str, entry: str, remove: Callable[[str], object]) -> None:
    """rmtree's error handler: make ``entry`` and its folder writable and remove it once more.
    git keeps its pack files read-only, which Windows refuses to remove; an archive can carry a
    read-only folder, whose files POSIX refuses to remove. Nothing outside the check's tree is
    touched, and no link (changing one would change what it points to). What still fails stays
    for the next round."""
    try:
        folder = os.path.dirname(entry)
        if os.path.commonpath([root, folder]) == root:
            _chmod_own(folder)
        _chmod_own(entry)
        remove(entry)
    except (OSError, ValueError):
        pass


def _chmod_own(path: str) -> None:
    """Make ``path`` writable when it belongs to the tree alone: never a link, and never a file
    with another hard link (a local `git clone` hard-links its objects to the source repository,
    whose permissions a chmod here would change too)."""
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400:
        return
    if not stat.S_ISDIR(st.st_mode) and st.st_nlink != 1:
        return
    if os.chmod in os.supports_follow_symlinks:
        os.chmod(path, stat.S_IRWXU, follow_symlinks=False)
    else:
        os.chmod(path, stat.S_IRWXU)


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _read_size(path: Path) -> int | None:
    """The megabytes the scan reported, or None while it has not (or is writing them now)."""
    try:
        text = path.read_text(encoding="ascii").strip()
    except (OSError, ValueError):
        return None
    return int(text) if text.isdigit() else None


class ScanContinues(TimeoutError):
    """The hook stopped waiting for a check that is still running. The caller decides its fate
    with ``scan.hand_over``: it goes on and records its verdict, or it is stopped.

    ``large``: the size of what it scans says it takes longer than the wait had left, so the wait
    stopped as soon as the size was known. ``too_large``: it says the check cannot even end
    before the ceiling. ``seconds_left``: how long it should still take, once the size is known.
    """

    def __init__(self, scan: RunningScan, *, large: bool = False,
                 too_large: bool = False) -> None:
        super().__init__("the check is still running")
        self.scan = scan
        self.large = large
        self.too_large = too_large
        self.seconds_left = scan.seconds_left()


class RunningScan:
    """A check the hook started: its supervisor process and the directory they share."""

    def __init__(self, proc: subprocess.Popen, tmp: str) -> None:
        self.proc = proc
        self.tmp = tmp
        self._started = time.monotonic()
        self._ends: float | None = None  # when the report should be in (monotonic), once known
        self._settled = False  # this hook has handed the check over, or stopped it
        # Once the wait is over, nothing this hook does with the check waits past this.
        self.deadline: float | None = None

    @property
    def pid(self) -> int:
        return self.proc.pid

    def seconds_left(self) -> float | None:
        return None if self._ends is None else self._ends - time.monotonic()

    @classmethod
    def start(cls, source: str, job: dict | None = None,
              deadline: float | None = None, *, mirror: bool = False,
              skills: tuple[str, ...] = (), marketplace: bool = False) -> RunningScan:
        """Start checking ``source`` in a supervisor that outlives this process.

        The check gets a temp directory of its own, removed by whoever finishes last (see the
        module docstring), and runs in an empty directory inside it, never in the project the agent
        works in: a ``json.py`` planted in an opened repository must not run inside the scanner,
        and a ``.skilltotal.toml`` there must not tune the scan of someone else's package.

        ``job`` is what the verdict is recorded under (the cache key, its time to live, the file the
        key names, when the check started, the engine, and the token of the check's marker). It
        goes to scan.json before the check starts, so a check whose hook goes away keeps its
        verdict all the same; and from now on the marker names the supervisor, not this process.

        The registry mirror settings and token reach the check only for a ``mirror`` check: any
        other package is read from the public registry, and nothing else gets the token.

        ``skills`` and ``marketplace`` narrow the check to the part of a repository the install
        takes (see ``selected_paths``).
        """
        root = tempfile.gettempdir()
        tmp = tempfile.mkdtemp(prefix=_CHECK_PREFIX, dir=root)
        try:
            cwd = os.path.join(tmp, "cwd")
            os.mkdir(cwd)
            secret = secrets.token_hex(16)
            spec = {"source": source, "hook_pid": os.getpid(), "ceiling": CEILING_S,
                    "secret": secret}
            if job is not None:
                spec["job"] = job
            if skills:
                spec["skills"] = list(skills)
            if marketplace:
                spec["marketplace"] = True
            Path(tmp, "scan.json").write_text(json.dumps(spec), encoding="utf-8")
            # The supervisor gets this process's temp directory, where it finds the check's.
            env = {**os.environ, **_interpreter()[1], "TMPDIR": root, "TEMP": root, "TMP": root,
                   SECRET_ENV: secret, "PYTHONIOENCODING": "utf-8"}
            if not mirror:
                for name in MIRROR_SETTINGS:
                    for key in [k for k in env if k.upper() == name]:
                        del env[key]
            proc = _spawn(_role_argv("supervise", tmp), cwd=cwd, env=env, **detached())
        except BaseException:
            remove_tree(tmp)
            raise
        if job is not None:
            pending().name_process(Marker(pending().marker_path(job["key"]), job["token"]),
                                   proc.pid, wait_s=min(2.0, _left(deadline, 2.0)))
        return cls(proc, tmp)

    def wait(self, timeout: float) -> dict:
        """The report, if the check ends within ``timeout`` seconds; else raises ScanContinues.

        The scan says how much text it is about to read as soon as it knows (``size``). When that
        says it needs longer than the wait has left, the wait stops at once: holding the agent
        until the deadline would end the same way, later.
        """
        deadline = time.monotonic() + timeout
        self.deadline = deadline + GRACE_S
        while True:
            try:
                self.proc.wait(timeout=max(0.0, min(_POLL_S, deadline - time.monotonic())))
            except subprocess.TimeoutExpired:
                pass
            else:
                return self._collect(self.deadline)
            now = time.monotonic()
            if self._ends is None:
                size = _read_size(Path(self.tmp, "size"))
                if size is not None:
                    estimate = scan_seconds(size)
                    if now - self._started + estimate > CEILING_S:
                        raise ScanContinues(self, too_large=True)
                    self._ends = now + estimate
                    if self._ends > deadline:
                        raise ScanContinues(self, large=True)
            if now >= deadline:
                raise ScanContinues(self)

    def hand_over(self, deadline: float | None = None) -> dict | None:
        """Leave the check to itself: it records its verdict as scan.json says. Returns the report
        instead when the check was done first: it is then the answer, and the caller keeps it as
        if it had come in time."""
        return self._settle(deadline)

    def stop(self, deadline: float | None = None) -> dict | None:
        """Stop the check, which then records nothing. Returns the report instead when the check
        was done first. Does nothing once this hook has handed the check over or stopped it."""
        if self._settled:
            return None
        try:
            Path(self.tmp, "abort").write_text("", encoding="ascii")
        except OSError:
            pass  # gone with its directory: the check is over anyway
        return self._settle(deadline)

    def _settle(self, deadline: float | None) -> dict | None:
        if self._settled:
            return None
        self._settled = True
        deadline = self.deadline if deadline is None else deadline
        if claim(Path(self.tmp, "done")):
            return None
        # The supervisor claimed the check first: it is done and exiting now, or it took the check
        # over, believing this hook gone, and goes on with it.
        try:
            self.proc.wait(timeout=_left(deadline, 10.0))
        except subprocess.TimeoutExpired:
            return None
        return self._collect(deadline)

    def _collect(self, deadline: float | None = None) -> dict:
        """The report of a check that ended while the hook was there to read it."""
        try:
            report = _read_json(Path(self.tmp, "report.json"))
            limit = _read_limit(Path(self.tmp, "limit"))
            why = _read_why(Path(self.tmp, "why"))
        finally:
            remove_tree(self.tmp, deadline)
        if not isinstance(report, dict):
            if limit is not None:
                raise OverSizeLimit(limit)
            if why is not None:
                raise ScanFailed(why)
            raise RuntimeError("the scan failed")
        return report


class ScanFailed(RuntimeError):
    """The check could not fetch the source; ``reason`` says why, in fixed words."""

    def __init__(self, category: str) -> None:
        from skilltotal.collector import FAILURE_CATEGORIES

        self.reason = FAILURE_CATEGORIES[category]
        super().__init__(self.reason)


def _read_why(path: Path) -> str | None:
    """The failure category a check named in its ``why`` file, if it is one of ours; else None."""
    from skilltotal.collector import FAILURE_CATEGORIES

    try:
        value = path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError):
        return None
    return value if value in FAILURE_CATEGORIES else None


class OverSizeLimit(RuntimeError):
    """The check stopped at a size limit; ``variable`` is the setting that raises it."""

    def __init__(self, variable: str) -> None:
        super().__init__(f"over the size limit set by {variable}")
        self.variable = variable


def _read_limit(path: Path) -> str | None:
    """The setting a check named in its ``limit`` file, if it is one of ours; else None."""
    from skilltotal.collector import LIMIT_VARIABLES

    try:
        name = path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError):
        return None
    return name if name in LIMIT_VARIABLES else None


# --- The check's own processes -------------------------------------------------------------------


def cache_file() -> Path:
    """The hook's verdict cache. Its directory also holds the markers (``hook-pending``)."""
    base = (os.environ.get("SKILLTOTAL_CACHE_DIR") or os.environ.get("XDG_CACHE_HOME")
            or os.environ.get("LOCALAPPDATA") or str(Path.home() / ".cache"))
    root = Path(base) if os.environ.get("SKILLTOTAL_CACHE_DIR") else Path(base) / "skilltotal"
    return root / "hook-cache.json"


def pending() -> Pending:
    return Pending(cache_file().parent / "hook-pending")


def _check_spec(tmp: Path, role: str) -> dict | None:
    """scan.json of the check in ``tmp``, or None when ``tmp`` is not a check this process may
    touch: a directory of this user's named ``skilltotal_hook_*``, whose scan.json carries the
    secret this process got in its environment. For the supervisor it sits directly in the temp
    directory; for the scan it is the temp directory, as the supervisor started it."""
    secret = os.environ.get(SECRET_ENV, "")
    try:
        real = Path(os.path.realpath(tmp))
        info = os.lstat(real)
        temp = os.path.normcase(os.path.realpath(tempfile.gettempdir()))
    except (OSError, ValueError):
        return None
    home = real.parent if role == "supervise" else real
    if (os.path.normcase(str(home)) != temp or not real.name.startswith(_CHECK_PREFIX)
            or not stat.S_ISDIR(info.st_mode)):
        return None
    if os.name != "nt" and (info.st_uid != os.getuid() or info.st_mode & 0o077):
        return None
    spec = _read_json(real / "scan.json")
    if not (secret and isinstance(spec, dict) and isinstance(spec.get("secret"), str)
            and hmac.compare_digest(spec["secret"].encode(), secret.encode())
            and isinstance(spec.get("source"), str)):
        return None
    return spec


def _job_of(spec: dict) -> dict | None:
    """What the check records its verdict under, as the hook wrote it to scan.json; None when the
    hook gave none (or gave something that is not one)."""
    job = spec.get("job")
    if not (isinstance(job, dict) and isinstance(job.get("key"), str)
            and isinstance(job.get("token"), str)):
        return None
    return job


def supervise(tmp: Path, remember: Callable[[dict, dict], object]) -> int:
    """The supervisor: run the scan within the ceiling, then finish the check.

    When the hook still waits, it reads the report itself. When the hook has handed the check over,
    or went away without a word, the check is this process's to finish: it calls
    ``remember(job, report)`` if the scan succeeded and nobody stopped it, frees the check's marker,
    and removes the check's directory. Returns 1, having touched nothing, when ``tmp`` is no check
    of a hook's.
    """
    spec = _check_spec(tmp, "supervise")
    if spec is None:
        return 1
    tmp = Path(os.path.realpath(tmp))
    job = _job_of(spec)
    # Found by the key, so it is always one of the hook's own markers.
    marker = Marker(pending().marker_path(job["key"]), job["token"]) if job else None
    hook = _watch_hook(int(spec.get("hook_pid", 0)))
    succeeded, ours = _run_scan(tmp, float(spec.get("ceiling", CEILING_S)), hook, marker)
    if not ours and claim(tmp / "done") and not hook.gone():
        return 0  # the hook still waits: it reads the report and removes the directory
    try:
        report = _read_json(tmp / "report.json") if succeeded else None
        if job is not None and isinstance(report, dict) and not (tmp / "abort").exists():
            remember(job, report)
    finally:
        Pending.release(marker)
        _step_out_of(tmp)
        remove_tree(tmp)
    return 0


def _run_scan(
    tmp: Path, ceiling: float, hook: _HookWatch, marker: Marker | None
) -> tuple[bool, bool]:
    """Run the scan until it ends, the hook stops it, or the ceiling. Returns whether it succeeded,
    and whether the check became this process's along the way: when the hook went away without a
    word, the check is kept as a background check, or stopped when it cannot be one."""
    env = {**os.environ, **_interpreter()[1], "TMPDIR": str(tmp), "TEMP": str(tmp),
           "TMP": str(tmp)}
    try:
        scan = _spawn(_role_argv("scan-into", str(tmp)), cwd=str(tmp / "cwd"), env=env,
                      **_own_group())
    except OSError:
        return False, False
    job = _contain(scan)
    try:
        deadline = time.monotonic() + ceiling
        ours = False
        while True:
            try:
                return scan.wait(timeout=0.5) == 0, ours
            except subprocess.TimeoutExpired:
                pass
            if (tmp / "abort").exists() or time.monotonic() >= deadline:
                _stop(scan, job)
                return False, ours
            if not ours and hook.gone():
                ours = True
                # Claimed here: the hook went without handing the check over (a hook that did
                # claimed it before it went).
                if claim(tmp / "done") and not _adopt(marker):
                    _stop(scan, job)
                    return False, ours
    finally:
        _close_job(job)  # whatever the scan left running ends with the job


def _adopt(marker: Marker | None) -> bool:
    """Keep a check whose hook went away as one of the background checks, if one more may run:
    its marker becomes a background one, counted against MAX_BACKGROUND under the lock."""
    if marker is None:
        return False  # nothing to record its verdict under
    store = pending()
    try:
        with store.lock(10.0):
            if store.background(time.time(), exclude=marker) >= MAX_BACKGROUND:
                return False
            return store.go_background(marker, None, pid=os.getpid())
    except (TimeoutError, OSError):
        return False


def _stop(proc: subprocess.Popen, job: Any = None) -> None:
    """Stop the scan and everything it started (a git clone, and git's own helpers)."""
    try:
        if hasattr(os, "killpg"):
            os.killpg(proc.pid, signal.SIGKILL)  # its process group
        elif job is not None:
            _kernel32().TerminateJobObject(job, 1)
        else:
            taskkill = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32",
                                    "taskkill.exe")
            subprocess.run(  # nosec B603 - the system's taskkill, on a process id
                [taskkill, "/T", "/F", "/PID", str(proc.pid)], stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30, check=False,
                creationflags=_CREATE_NO_WINDOW)  # the supervisor has no console to lend it
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        pass


_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
_PROCESS_SET_QUOTA = 0x0100
_PROCESS_TERMINATE = 0x0001


def _contain(proc: subprocess.Popen) -> Any:
    """On Windows, a job object holding the scan, and so everything the scan starts from now on,
    which ends them all when it is terminated or closed. Windows has no process group to kill
    the way POSIX does, and a git clone left running would outlive the stopped scan. None
    elsewhere, and when Windows refuses (``_stop`` then ends the tree with taskkill)."""
    if os.name != "nt":
        return None
    import ctypes

    kernel32 = _kernel32()
    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        return None
    limits = _job_limits()()
    limits.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    handle = None
    try:
        if not kernel32.SetInformationJobObject(job, _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                                                ctypes.byref(limits), ctypes.sizeof(limits)):
            raise OSError("no job limits")
        handle = kernel32.OpenProcess(_PROCESS_SET_QUOTA | _PROCESS_TERMINATE, False, proc.pid)
        if not handle or not kernel32.AssignProcessToJobObject(job, handle):
            raise OSError("not in the job")
    except OSError:
        kernel32.CloseHandle(job)
        return None
    finally:
        if handle:
            kernel32.CloseHandle(handle)
    return job


def _close_job(job: Any) -> None:
    if job is not None:
        _kernel32().CloseHandle(job)


def _job_limits() -> Any:
    """JOBOBJECT_EXTENDED_LIMIT_INFORMATION, as ctypes lays it out."""
    import ctypes
    from ctypes import wintypes

    class Basic(ctypes.Structure):
        _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64),
                    ("PerJobUserTimeLimit", ctypes.c_int64), ("LimitFlags", wintypes.DWORD),
                    ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t),
                    ("ActiveProcessLimit", wintypes.DWORD), ("Affinity", ctypes.c_size_t),
                    ("PriorityClass", wintypes.DWORD), ("SchedulingClass", wintypes.DWORD)]

    class Io(ctypes.Structure):
        _fields_ = [(name, ctypes.c_uint64) for name in (
            "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
            "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

    class Extended(ctypes.Structure):
        _fields_ = [("BasicLimitInformation", Basic), ("IoInfo", Io),
                    ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t),
                    ("PeakJobMemoryUsed", ctypes.c_size_t)]

    return Extended


def _step_out_of(tmp: Path) -> None:
    """Leave ``tmp`` before removing it: Windows refuses to remove a process's working directory."""
    try:
        here, gone = Path.cwd().resolve(), tmp.resolve()
        if here == gone or gone in here.parents:
            os.chdir(gone.parent)
    except OSError:
        pass


def scan_into(tmp: Path) -> int:
    """The scan: scan what ``scan.json`` names, say how much text it is about to read as soon as
    it knows, and write the report beside it.

    The size goes to ``size`` in whole megabytes, as the hosted service's scan runner reports it:
    for a GitHub repository the collector measures it before cloning; anything else is measured
    on disk once it is fetched and extracted. That is why this runs the collector and the analysis
    itself instead of ``engine.analyze``, which adds two notes about the source besides (a link it
    normalized, archive entries it left out); the hook's verdict uses neither. Returns 1, having
    touched nothing, when ``tmp`` is no check of a hook's.
    """
    from skilltotal.collector import (
        CollectionError,
        SizeLimitError,
        collect,
        failure_category,
        parse_git_url,
    )
    from skilltotal.engine import analyze_directory

    spec = _check_spec(tmp, "scan-into")
    if spec is None:
        return 1
    tmp = Path(os.path.realpath(tmp))
    source = str(spec["source"])
    size_file = tmp / "size"

    def report_size(size: TreeSize) -> None:
        try:
            size_file.write_text(str(round(size.readable / 1024 / 1024)), encoding="ascii")
        except OSError:
            pass  # the hook then waits as it would have anyway; the scan goes on

    names = spec.get("skills")
    names = [n for n in names if isinstance(n, str)] if isinstance(names, list) else []
    try:
        with collect(source, on_size=report_size) as ctx:
            if not size_file.exists():
                report_size(tree_size(ctx.root))
            folders = None
            if spec.get("marketplace"):
                # The repository the marketplace is: a plugin source naming it is part of it.
                clone_url, _, subpath, _ = parse_git_url(source)
                own = repo_key(clone_url) if subpath is None else None
                selected, folders = marketplace_paths(ctx.root, own)
            else:
                selected = selected_paths(ctx.root, names)
            if selected is None:
                result = analyze_directory(ctx.root, ctx.component).to_dict()
            else:
                # The selected paths, copied where they sit in the repository (so a finding names
                # the file as the repository does), are all that is read.
                with tempfile.TemporaryDirectory(dir=tmp) as staged:
                    for path in selected:
                        _copy_into(ctx.root, path, Path(staged))
                    result = analyze_directory(Path(staged), ctx.component).to_dict()
                result["selected"] = selected
            if folders is not None:
                result["plugin_folders"] = folders  # to name a malicious plugin
            # Submodules are never fetched for a scan, so what they hold was not read.
            tempdir = ctx._tempdir.name if ctx._tempdir is not None else None
            result["submodules"] = submodules(ctx.root, checkout_top(ctx.root, tempdir),
                                              selected)
    except SizeLimitError as exc:
        # Which limit refused it, so the hook can name the setting instead of "the scan failed".
        write_atomic(tmp / "limit", exc.variable)
        raise
    except CollectionError as exc:
        # Why it could not be fetched (no git, no such package), as a fixed category.
        category = failure_category(exc)
        if category is not None:
            write_atomic(tmp / "why", category)
        raise
    write_atomic(tmp / "report.json", json.dumps(result))
    return 0


# --- The part of a repository an install takes ---------------------------------------------------

# Where Claude Code reads a marketplace's catalogue.
MARKETPLACE_CATALOGUE = ".claude-plugin/marketplace.json"
# A skill name the hook narrows a check to (what `--skill` gave).
_SKILL_SELECTOR = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,99}")
_FRONTMATTER = re.compile(r"---\r?\n([\s\S]*?)\r?\n---\r?\n?[\s\S]*\Z")
# The characters JavaScript's trim() removes.
_JS_SPACE = ("\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008"
             "\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff")


def selected_paths(root: Path, skills: list[str]) -> list[str] | None:
    """The folders under ``root`` that ``npx skills add --skill`` copies, relative and with ``/``;
    None for the whole repository.

    The installer copies the folder of each named skill, the folder whose SKILL.md names it
    (vercel-labs/skills: ``discoverSkills``, ``filterSkills``, ``copyDirectory``, read 2026-12-16),
    wherever in the repository it is: its standard folders first, then any folder at all when a
    name is not found there. So every folder whose SKILL.md gives one of the names, in any letter
    case or with spaces and ``_`` read as ``-``, is taken, which holds whatever the installer
    picks. Text in a skill pointing to files outside its folder (``../shared/x.sh``) does not
    bring those files along; a link in the folder does, so a repository with any symbolic link or
    junction is read whole. So is one with a name that matches no folder, or with a SKILL.md whose
    name the hook cannot read exactly as the installer does (the selection would then be a guess).

    pip, uv and uvx installing ``git+...#subdirectory=X`` are never narrowed: they build in a full
    checkout, where setup.py can read any file of it.
    """
    if not skills or any(not _SKILL_SELECTOR.fullmatch(name) for name in skills):
        return None
    found: list[str] = []
    matched: set[str] = set()
    for folder, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d != ".git"]  # the checkout's own git data
        here = Path(folder)
        if any(_is_link(here / name) for name in (*dirs, *files)):
            return None  # the installer follows links inside the repository
        candidates = [f for f in files if f.lower() == "skill.md"]
        if not candidates:
            continue
        if len(candidates) > 1:
            return None  # which one the installer reads depends on how it sorts names
        name = _skill_md_name(here / candidates[0])
        if name is False:
            return None  # a name that cannot be read exactly: the selection would be a guess
        if name is None:
            continue
        hits = {s for s in skills if _same_skill(s, name)}
        if not hits:
            continue
        relative = here.relative_to(root).as_posix()
        if relative == ".":
            return None  # the skill is the whole repository
        found.append(relative)
        matched |= hits
    if not found or matched != set(skills):
        return None
    return _outermost(found)


def _outermost(paths: list[str]) -> list[str]:
    """The paths, less any inside another one (read with it), sorted."""
    paths = sorted(set(paths))
    return [p for p in paths if not any(p.startswith(f"{o}/") for o in paths if o != p)]


def _same_skill(asked: str, name: str) -> bool:
    """Whether ``--skill asked`` selects a skill named ``name``: the installer compares them in
    lower case, then with runs of spaces and ``_`` read as ``-`` (``matchSkillName``). Both
    comparisons count: the second applies when nothing matched the first, and the union holds
    whichever the installer used."""
    def key(text: str) -> str:
        return re.sub(r"[\s_]+", "-", text.lower())

    return asked.lower() == name.lower() or key(asked) == key(name)


def _skill_md_name(path: Path) -> str | None | bool:
    """The skill name a SKILL.md gives, as the skills installer reads it (``parseSkillMd``): the
    front matter by the installer's own fast reader (``tryFastParseSimpleYaml``), the name and
    description cleaned as its ``sanitizeMetadata`` cleans them. None when the installer skips the
    file (no name or description); False when the hook cannot be sure what the installer reads:
    a block the fast reader gives up on, which the installer then reads with a full YAML parser
    this does not reproduce, or a name with terminal escapes or letters beyond ASCII."""
    try:
        text = path.read_bytes().decode("utf-8", "replace")
    except OSError:
        return False
    match = _FRONTMATTER.match(text, _front_offset(text))
    if not match:
        return None
    data = _fast_yaml(match.group(1))
    if data is None:
        return False
    name, description = data.get("name"), data.get("description")
    if not (isinstance(name, str) and name and isinstance(description, str) and description):
        return None
    if "\x1b" in name or "\x1b" in description:
        return False
    name, description = _sanitize(name), _sanitize(description)
    if not (name and description):
        return None
    return name if name.isascii() else False


def _sanitize(text: str) -> str:
    """The installer's ``sanitizeMetadata`` for text with no terminal escape: control characters
    but tab and newline dropped, line breaks read as one space, trimmed."""
    kept = "".join(c for c in text
                   if c in "\t\n" or not (ord(c) <= 0x1F or 0x7F <= ord(c) <= 0x9F))
    return re.sub(r"[\r\n]+", " ", kept).strip(_JS_SPACE)


_BAIL = object()
_SIMPLE_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*")
_YAML_INDICATOR = re.compile(r"[-?:,\[\]{}#&*!|>'\"%@`]")
_YAML_KEYWORD = re.compile(r"(?:true|false|null|~|yes|no|on|off)", re.IGNORECASE)
_YAML_NUMBER = re.compile(r"[+-]?(?:\d|\.\d|0x|0o|\.inf|\.nan)", re.IGNORECASE)
_UNSAFE_KEYS = frozenset({"__proto__", "constructor", "prototype"})


def _fast_yaml(body: str) -> dict[str, Any] | None:
    """The skills installer's ``tryFastParseSimpleYaml`` (``frontmatter-fast.ts``), step for
    step: top-level keys with plain scalars and one level of nested keys; None where it gives up
    and the installer reads the block with a full YAML parser instead."""
    if "\t" in body:
        return None
    result: dict[str, Any] = {}
    current: dict[str, Any] | None = None
    current_has_keys = False
    current_indent = -1
    for line in re.split(r"\r?\n", body):
        if len(line) > 8192 or any(c in line for c in "\r\u0085\u2028\u2029"):
            return None
        if line.strip(_JS_SPACE) == "":
            continue
        indent = len(line) - len(line.lstrip(" "))
        content = line[indent:]
        if content[0] == "#":
            return None
        if indent == 0:
            if current is not None and not current_has_keys:
                return None
            current, current_has_keys, current_indent = None, False, -1
            parsed = _simple_key_value(content)
            if parsed is None:
                return None
            key, raw = parsed
            if key in _UNSAFE_KEYS or key in result:
                return None
            if raw is None or raw.strip(_JS_SPACE) == "":
                current = {}
                result[key] = current
            else:
                value = _simple_scalar(raw)
                if value is _BAIL:
                    return None
                result[key] = value
        else:
            if current is None:
                return None  # a continued value (`name: code` then `  review`) gives up here
            if current_indent == -1:
                current_indent = indent
            elif indent != current_indent:
                return None
            parsed = _simple_key_value(content)
            if parsed is None or parsed[1] is None:
                return None
            key, raw = parsed
            if key in _UNSAFE_KEYS or key in current:
                return None
            value = _simple_scalar(raw)
            if value is _BAIL:
                return None
            current[key] = value
            current_has_keys = True
    if current is not None and not current_has_keys:
        return None
    return result


def _simple_key_value(content: str) -> tuple[str, str | None] | None:
    """``parseSimpleKeyValue``: ``key: value`` (value None after a bare ``key:``)."""
    colon = content.find(":")
    if colon <= 0:
        return None
    key = content[:colon]
    if not _SIMPLE_KEY.fullmatch(key):
        return None
    after = colon + 1
    if after == len(content):
        return key, None
    if content[after] != " ":
        return None
    start = after + 1
    while start < len(content) and content[start] == " ":
        start += 1
    return key, content[start:]


def _simple_scalar(raw: str) -> Any:
    """``parseSimpleScalar``: a quoted or plain scalar, ``true``/``false``; _BAIL otherwise."""
    value = raw.rstrip(_JS_SPACE)
    if not value:
        return _BAIL
    first = value[0]
    if first in "\"'":
        if len(value) < 2 or value[-1] != first:
            return _BAIL
        inner = value[1:-1]
        if first in inner or (first == '"' and "\\" in inner):
            return _BAIL
        return inner
    if (_YAML_INDICATOR.match(value) or ": " in value or " #" in value or value.endswith(":")
            or value in ("---", "...")):
        return _BAIL
    if value == "true":
        return True
    if value == "false":
        return False
    if _YAML_KEYWORD.fullmatch(value) or _YAML_NUMBER.match(value):
        return _BAIL
    return value


def _front_offset(text: str) -> int:
    """Where the installer looks for the front matter: past a byte order mark, blank lines and
    HTML comments, at the start of a line (``frontmatterOffset``)."""
    i = 1 if text.startswith("\ufeff") else 0
    while i < len(text):
        if text[i] in " \t\r\n":
            i += 1
        elif text.startswith("<!--", i):
            end = text.find("-->", i + 4)
            if end == -1:
                return 0
            i = end + 3
        else:
            break
    return i if i == 0 or text[i - 1] in "\n\ufeff" else 0


def marketplace_paths(root: Path, own: tuple[str, str] | None = None,
                      ) -> tuple[list[str] | None, dict[str, list[str]]]:
    """What ``claude plugin marketplace add`` makes installable from the repository at ``root``:
    the paths to check, relative and with ``/``, and the folders of each plugin by its name (to
    name a malicious one).

    The paths are its catalogue and the folder of every plugin the catalogue lists in the
    repository: by a path, or by a source naming the repository itself (``own``, as
    ``repo_key`` gives it; a ``git-subdir`` source takes its folder). A plugin from a clearly
    different repository or from npm is checked when it is installed. None for the whole
    repository: no plain catalogue file, a plugin that is the repository itself (``./``, or its
    own repository named as a source), a path that cannot be read, a source that cannot be told
    apart from the repository, a link.
    """
    from skilltotal.plugin_sources import _MAX_FILE, _load

    catalogue = root / MARKETPLACE_CATALOGUE
    try:
        plain = (stat.S_ISREG(os.lstat(catalogue).st_mode) and not _is_link(catalogue.parent)
                 and catalogue.stat().st_size <= _MAX_FILE)
    except OSError:
        return None, {}
    data = _load(catalogue) if plain else None
    entries = data.get("plugins") if isinstance(data, dict) else None
    if not isinstance(data, dict) or not isinstance(entries, list):
        return None, {}
    base = root.resolve()
    paths: list[str] | None = [MARKETPLACE_CATALOGUE]
    plugins: dict[str, list[str]] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            paths = None
            continue
        name = entry.get("name")
        name = name if isinstance(name, str) else ""
        folder = _plugin_folder(name, entry.get("source"), root, data, own)
        if folder is _ELSEWHERE:
            continue
        if folder is None or folder == base or _has_link(folder):
            paths = None  # what installs cannot be told apart from the rest
            continue
        relative = folder.relative_to(base).as_posix()
        plugins.setdefault(name, []).append(relative)
        if paths is not None:
            paths.append(relative)
    return (None if paths is None else [paths[0], *_outermost(paths[1:])]), plugins


# A catalogue entry's plugin from somewhere other than the marketplace's repository.
_ELSEWHERE = object()
_REPO_URL = re.compile(r"(?:https?://|ssh://|git://)?(?:[^@/]+@)?([a-z0-9.-]+)(?::[0-9]+)?[/:]"
                       r"([^?#]+)")


def repo_key(url: str) -> tuple[str, str] | None:
    """(host, path) of a git repository URL, in lower case, without ``.git`` or a trailing ``/``,
    to tell whether two URLs name one repository; None when it cannot be read."""
    text = url.strip().lower().rstrip("/")
    text = text.removesuffix(".git").rstrip("/")
    match = _REPO_URL.fullmatch(text)
    if not match:
        return None
    host, path = match.group(1).removeprefix("www."), match.group(2).strip("/")
    return (host, path) if path else None


def _plugin_folder(name: str, source: object, root: Path, catalogue: dict[str, Any],
                   own: tuple[str, str] | None) -> Path | object | None:
    """The folder in the repository a catalogue entry installs, _ELSEWHERE for one from a clearly
    different repository or npm, None when that cannot be told."""
    from skilltotal.plugin_sources import _inside, _relative

    if isinstance(source, str):
        found = _relative(name, source, root, catalogue)
        return Path(found[0].source).resolve() if found and found[0].source else None
    if not isinstance(source, dict):
        return None
    kind = source.get("source")
    if kind == "npm":
        return _ELSEWHERE
    if kind == "github":
        repo = source.get("repo")
        valid = isinstance(repo, str) and "://" not in repo and repo.strip("/").count("/") == 1
        key = repo_key(f"github.com/{repo}") if valid else None
    elif kind in ("url", "git-subdir"):
        url = source.get("url")
        key = repo_key(url) if isinstance(url, str) else None
    else:
        return None  # an archive, a command, a kind not known: read the whole repository
    if key is None or own is None or (key[0] == "github.com" and key[1].count("/") != 1):
        return None
    if key != own:
        return _ELSEWHERE
    if kind != "git-subdir":
        return root.resolve()  # the marketplace's own repository: all of it
    sub = source.get("path")
    target = _inside(root, sub.strip("/")) if isinstance(sub, str) else None
    return target if target is not None and target.is_dir() else None


def _has_link(folder: Path) -> bool:
    """Whether anything under ``folder`` is a symbolic link or junction."""
    for here, dirs, files in os.walk(folder):
        if any(_is_link(Path(here) / name) for name in (*dirs, *files)):
            return True
    return False


_GITMODULES_KEY = re.compile(r"([A-Za-z][A-Za-z0-9-]*)\s*=\s*(.*)")


def submodules(root: Path, top: Path, selected: list[str] | None) -> list[str]:
    """The URLs of the git submodules inside what is installed from the checkout at ``top``
    (``root``, or the ``selected`` paths under it); "" for one, or a ``.gitmodules``, that
    cannot be read plainly. The scan never fetches a submodule, so its folder was not read; the
    skills installer fetches those on the repository's own host."""
    try:
        text = (top / ".gitmodules").read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return []
    except OSError:
        return [""]
    modules: list[dict[str, str]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if re.fullmatch(r'\[submodule\s+"[^"\\]*"\]', line):
            modules.append({})
            continue
        pair = _GITMODULES_KEY.fullmatch(line)
        if not modules or not pair or "\\" in pair.group(2):
            return [""]  # an include, a continued line, an escape: not read plainly
        key, value = pair.group(1).lower(), pair.group(2).strip()
        if key == "path" and any(c in value for c in '";#'):
            return [""]  # quoting or a comment git reads its own way: where it is is not known
        if len(value) >= 2 and value[0] == value[-1] == '"':
            value = value[1:-1]
        modules[-1][key] = value
    try:
        inside = root.resolve().relative_to(top.resolve()).as_posix()
    except (OSError, ValueError):
        return [""]
    scope = [inside] if selected is None else [
        p if inside == "." else f"{inside}/{p}" for p in selected]
    urls: list[str] = []
    for module in modules:
        path = module.get("path", "").strip("/")
        if not path:
            urls.append("")
            continue
        if any(s == "." or path == s or path.startswith(f"{s}/") or s.startswith(f"{path}/")
               for s in scope):
            urls.append(module.get("url", ""))
    return list(dict.fromkeys(urls))


def checkout_top(root: Path, tempdir: str | None) -> Path:
    """The top of the git checkout ``root`` is in: the collector clones into ``<temp>/repo``."""
    if tempdir:
        top = Path(tempdir) / "repo"
        try:
            root.resolve().relative_to(top.resolve())
            return top
        except (OSError, ValueError):
            pass
    return root


def _is_link(path: Path) -> bool:
    """A symbolic link, or on Windows a junction (any reparse point)."""
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400)


def _copy_into(root: Path, relative: str, staged: Path) -> None:
    """Copy ``root/relative`` (a folder or a file, with no links in it) to the same place under
    ``staged``."""
    source, target = root / relative, staged / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    if source.is_dir():
        shutil.copytree(source, target, symlinks=True, dirs_exist_ok=True)
    else:
        shutil.copy2(source, target)


# Folders an index never opens, so they are no part of the work ahead.
_NOT_INDEXED = frozenset({".git", ".hg", ".svn", "node_modules"})


def tree_size(root: Path) -> TreeSize:
    """The bytes under ``root``, and the part an index would read: the same measure the collector
    takes of a GitHub tree before cloning it, here taken on disk."""
    from skilltotal.collector import TreeSize, _readable_bytes
    from skilltotal.file_index import walk_files

    total = readable = 0
    for path in walk_files(root, skip=lambda name: name in _NOT_INDEXED):
        try:
            size = path.stat().st_size
        except OSError:
            continue
        total += size
        readable += _readable_bytes(path.relative_to(root).as_posix(), size)
    return TreeSize(total=total, readable=readable)


# --- One check per artifact, and at most MAX_BACKGROUND going on without a hook -----------------


@dataclass(frozen=True)
class Marker:
    """A marker this process wrote; ``token`` tells it from a marker another check wrote since."""

    path: Path
    token: str
    started: float = 0.0


class AlreadyRunning(Exception):
    """A live check of the same artifact holds the marker."""

    def __init__(self, age: float, seconds_left: float | None) -> None:
        super().__init__("a check of this artifact is already running")
        self.age = age
        self.seconds_left = seconds_left


class Pending:
    """The checks running now: one marker file per cache key in ``directory``.

    A marker names the process the check depends on (the hook while it waits, the supervisor once
    the check goes on alone), when the check started, whether it runs in the background, and when
    it is expected to end. A marker whose process is gone, or older than the ceiling, is stale: its
    check is over, whatever the file says.
    """

    def __init__(self, directory: Path) -> None:
        self.dir = directory

    def marker_path(self, key: str) -> Path:
        return self.dir / (hashlib.sha256(key.encode("utf-8")).hexdigest()[:40] + ".json")

    def claim(self, key: str, now: float, wait_s: float = 2.0) -> Marker | None:
        """Mark ``key`` as being checked by this process.

        Raises AlreadyRunning while a live check holds the marker. A stale marker is replaced under
        the lock: two hooks that both found it stale must not both replace it, the second removing
        the first one's fresh marker. Returns None when no marker can be written at all: the check
        then runs only while the hook waits for it.
        """
        path = self.marker_path(key)
        token = secrets.token_hex(8)
        record = json.dumps({"pid": os.getpid(), "started": now, "token": token,
                             "background": False, "ends": None})
        try:
            self.dir.mkdir(parents=True, exist_ok=True)
        except OSError:
            return None
        made = _create(path, record)
        if made is None:
            _raise_if_live(path, now)
            try:
                with self.lock(wait_s):
                    _raise_if_live(path, now)  # someone may have replaced it a moment ago
                    _unlink(path)
                    made = _create(path, record)
            except (TimeoutError, OSError):
                return None
            if made is None:
                _raise_if_live(path, now)  # a hook that found no marker got there first
        return Marker(path, token, now) if made else None

    def name_process(self, marker: Marker, pid: int, wait_s: float = 2.0) -> bool:
        """The check's marker names process ``pid`` from now on: its supervisor, which the
        marker must name, not the hook, for the check to count as running if the hook goes."""
        try:
            with self.lock(wait_s):
                return _update(marker, pid=pid)
        except (TimeoutError, OSError):
            return False

    def go_background(self, marker: Marker, ends: float | None, pid: int | None = None) -> bool:
        """The check goes on without a hook (and, with ``pid``, under that process). The caller
        holds the lock. False when the marker is no longer this check's."""
        return _update(marker, background=True, ends=ends, **({} if pid is None else {"pid": pid}))

    def background(self, now: float, exclude: Marker) -> int:
        """How many other checks go on without a hook now. Stale markers are removed on the way."""
        running = 0
        for path in self.dir.glob("*.json"):
            if path == exclude.path:
                continue
            info = _live(path, now)
            if info is None:
                _unlink(path)
            elif info.get("background") is True:
                running += 1
        return running

    def lock(self, wait_s: float = 5.0) -> Any:
        """The lock under which markers are replaced, counted, and joined to the background."""
        self.dir.mkdir(parents=True, exist_ok=True)
        return file_lock(self.dir / "pending.lock", wait_s=wait_s)

    @staticmethod
    def release(marker: Marker | None) -> None:
        """Remove ``marker``, unless another check has replaced it since."""
        if marker is None:
            return
        info = _read_json(marker.path)
        if isinstance(info, dict) and info.get("token") == marker.token:
            _unlink(marker.path)


def _live(path: Path, now: float) -> dict | None:
    """The marker at ``path`` while its check runs; None when it is stale or gone."""
    info = _read_json(path)
    if not isinstance(info, dict):
        # Being written at this moment, or garbage: give a writer a few seconds.
        try:
            age = now - path.stat().st_mtime
        except OSError:
            return None
        return {"started": now} if 0 <= age < 5 else None
    # Read from a file, so anything: json.loads takes Infinity and NaN for numbers, and a flag
    # for an integer. A marker counts only with plain numbers where numbers belong.
    pid, started, ends = info.get("pid"), info.get("started"), info.get("ends")
    if type(pid) is not int or pid <= 0 or not _finite(started):
        return None
    if ends is not None and not _finite(ends):
        return None
    if not 0 <= now - started < CEILING_S or not pid_alive(pid):
        return None
    return info


def _finite(value: object) -> bool:
    """A plain number: an int or a float, not a flag, not infinite, not NaN."""
    return (isinstance(value, (int, float)) and not isinstance(value, bool)
            and math.isfinite(value))


def _update(marker: Marker, **fields: Any) -> bool:
    info = _read_json(marker.path)
    if not (isinstance(info, dict) and info.get("token") == marker.token):
        return False
    try:
        write_atomic(marker.path, json.dumps({**info, **fields}))
    except OSError:
        return False
    return True


def _raise_if_live(path: Path, now: float) -> None:
    info = _live(path, now)
    if info is not None:
        ends = info.get("ends")
        left = ends - now if _finite(ends) else None
        raise AlreadyRunning(now - float(info.get("started", now)), left)


def _create(path: Path, record: str) -> bool | None:
    """Create the marker ``path`` holding ``record``: True; None when one is there already; False
    when none can be written. Windows refuses for a moment a file another process is deleting."""
    for _ in range(20):
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            return None
        except PermissionError:
            time.sleep(0.025)
            continue
        except OSError:
            return False
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(record)
        return True
    return None if path.exists() else False


def _unlink(path: Path) -> None:
    """Remove ``path``. Windows refuses for as long as another process has the file open, which a
    hook reading a marker does for a moment, so a refusal is retried briefly."""
    for _ in range(20):
        try:
            path.unlink()
            return
        except FileNotFoundError:
            return
        except PermissionError:
            time.sleep(0.05)
        except OSError:
            return


# --- The verdict cache: one writer at a time -----------------------------------------------------


@contextmanager
def file_lock(path: Path, *, wait_s: float = 15.0) -> Iterator[None]:
    """Hold an exclusive lock on ``path`` while the block runs (for a read-modify-write).

    The lock is the operating system's (``fcntl.flock``, ``msvcrt.locking``) on a lock file that
    stays in place: it ends with the process that holds it, however that process ends. So no lock
    is ever left behind, and no waiter has to judge whether a lock file is stale, which two waiters
    could judge at once and both take it. Whatever is in the way (the lock is held; on Windows, the
    file is being opened elsewhere) is waited out; past ``wait_s``, TimeoutError.
    """
    deadline = time.monotonic() + max(0.0, wait_s)
    fd: int | None = None
    while True:
        try:
            if fd is None:
                fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
            _lock(fd)
            break
        except OSError:
            if time.monotonic() >= deadline:
                if fd is not None:
                    os.close(fd)
                raise TimeoutError(f"{path.name} is still held") from None
            time.sleep(0.02)
    try:
        yield
    finally:
        try:
            _unlock(fd)
        except OSError:
            pass
        os.close(fd)


def _lock(fd: int) -> None:
    """Lock the file without waiting; OSError when someone else holds it."""
    if os.name == "nt":
        import msvcrt

        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)  # type: ignore[attr-defined]
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _unlock(fd: int) -> None:
    if os.name == "nt":
        import msvcrt

        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)  # type: ignore[attr-defined]
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_UN)


def write_atomic(path: Path, text: str, deadline: float | None = None) -> None:
    """Replace ``path`` with ``text`` in one step: a reader sees the old file or the new one.

    Windows refuses to replace a file another process has open, and readers keep the cache open for
    a moment, so the replace is retried for a second at most (and not past ``deadline``).
    """
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    end = time.monotonic() + min(1.0, _left(deadline, 1.0))
    try:
        tmp.write_text(text, encoding="utf-8")
        while True:
            try:
                os.replace(tmp, path)
                return
            except PermissionError:
                if time.monotonic() >= end:
                    raise
                time.sleep(0.05)
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass
