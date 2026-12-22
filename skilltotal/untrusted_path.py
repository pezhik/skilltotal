"""Paths that a component, a project's config or a command names, judged before the disk is touched.

On Windows the file system is also a network client: a mere existence check on ``//host/share/x``
connects to that host and may offer it the user's credentials, and a device name (``CON``) opens
the device. So a string somebody else wrote is judged by its text first, here, and only then handed
to the system. Shares and addresses are refused on every system, device names where they exist.
"""

from __future__ import annotations

import os
import posixpath
import re
from pathlib import Path, PureWindowsPath

_ADDRESS = re.compile(r"file:|[A-Za-z][A-Za-z0-9+.-]+://", re.IGNORECASE)
# `CON`, `aux.txt`, `NUL .js`: Windows opens the device whatever follows. The superscript digits
# are devices too.
_WINDOWS_DEVICE = re.compile(
    r"(?:con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[0-9\xb9\xb2\xb3]) *(?:[.:].*)?",
    re.IGNORECASE)


def _names_device(path: str) -> bool:
    return os.name == "nt" and any(
        _WINDOWS_DEVICE.fullmatch(part) for part in path.replace("\\", "/").split("/"))


def is_network_or_device(text: str) -> bool:
    """Whether ``text``, used as a path, could reach another machine or a device: a network share
    with any mix of slashes (``//host/x``), a device path (``//./x``, ``//?/x``, ``/??/x``, with
    either slash), a ``file:`` or other address, and on Windows a device name or a file stream. A
    path on a local drive is neither."""
    path = text.strip().replace("\\", "/")
    if "\x00" in path or path.startswith(("//", "/??/")) or _ADDRESS.match(path):
        return True
    return _names_device(path) or (os.name == "nt" and ":" in path[2:])


def inside_by_name(base: Path, start: Path, spec: str) -> bool:
    """True when ``spec`` from ``start`` names a path inside ``base`` by its text alone: relative,
    with no drive, share, device or address in it, and no way up out of ``base``.

    Checked before anything touches the file system: resolving a share named in a scanned
    package.json could make the scanner send the user's NTLM credentials to a host of the package
    author's choosing (security review, 2026-10-15).
    """
    if not spec or "\x00" in spec:
        return False
    if spec.startswith(("/", "\\")) or PureWindowsPath(spec).anchor or ":" in spec:
        return False
    if _names_device(spec):
        return False
    joined = posixpath.normpath(posixpath.join(start.as_posix(), spec.replace("\\", "/")))
    root = posixpath.normpath(base.as_posix())
    if root == ".":
        return joined != ".." and not joined.startswith("../")
    return joined == root or joined.startswith(root.rstrip("/") + "/")


def path_is_file(path: Path) -> bool:
    """``path.is_file()`` for a path a component spells out: False when the system refuses the
    name, as it does one longer than 255 bytes (``Path.is_file`` raises then before Python 3.14).
    """
    try:
        return path.is_file()
    except (OSError, ValueError):
        return False


def path_is_dir(path: Path) -> bool:
    """``path.is_dir()`` for a path a component spells out: see ``path_is_file``."""
    try:
        return path.is_dir()
    except (OSError, ValueError):
        return False
