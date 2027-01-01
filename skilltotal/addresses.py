"""Whether every program that reads an address agrees on the host in it.

An install command's address is read more than once: by the hook, the installer, git, curl. They
disagree when it is written oddly. For ``https://evil.invalid\\@github.com/o/r`` npm contacts
evil.invalid (its URL parser takes a backslash for a slash), and others read a login in front of
github.com; git decodes ``%2F`` before it looks for the host. Such an address is *disputed*: nothing
may be said about its host, and the person is asked with the address in front of them.

The test lists what is plain, not what is odd, so a trick nobody thought of is disputed too.
"""

from __future__ import annotations

import re

# URL parsers drop a tab or a newline wherever it stands.
_DROPPED = re.compile(r"[\x00-\x1f\x7f]+")
# The scheme, after the name an installer may give the package (`x@https://...`, `x @ https://...`).
_SCHEME = re.compile(r"(?:[^:/\\#]*@ *)?([A-Za-z][A-Za-z0-9+.-]+):(.*)", re.DOTALL)
# Schemes that go to a host: npm takes `https:evil.invalid/x`, without `//`, for an address too.
_NETWORK = re.compile(r"(?:git|hg|svn|bzr)\+.*|https?|wss?|ftps?|git|ssh|svn|rsync", re.IGNORECASE)
# What may stand between `//` and the first slash: a plain user name, a host, and a port or the
# first part of an scp-style path (`git+ssh://git@github.com:owner/repo`).
_NAME = r"[\w.~!$&'()*+,;=-]*"
_HOST = r"(?:[\w.-]+|\[[0-9A-Fa-f:.]+\])(?::[\w.~-]*)?"
_AUTHORITY = re.compile(rf"(?:{_NAME}@)?{_HOST}", re.ASCII)
# Over http(s) a plain `name:password@` is a login to every program; over ssh and git:// the name
# can be taken for the host.
_WEB = re.compile(r"(?:git\+)?https?", re.IGNORECASE)
_WEB_AUTHORITY = re.compile(rf"(?:{_NAME}(?::{_NAME})?@)?{_HOST}", re.ASCII)


def disputed(address: str) -> bool:
    """Whether two programs may read different hosts in ``address``, which may have a package name
    and an ``@`` in front. Text with no network address in it (``left-pad``, ``./dir``,
    ``github:o/r``) is not disputed."""
    found = _SCHEME.match(_DROPPED.sub("", address).strip())
    if found is None:
        return False
    scheme, rest = found.groups()
    if scheme.lower() in ("file", "git+file"):
        return False  # a path: no host is read from it
    if not rest.startswith("//"):
        return bool(_NETWORK.fullmatch(scheme))
    plain = _WEB_AUTHORITY if _WEB.fullmatch(scheme) else _AUTHORITY
    if "\\" in rest or not plain.fullmatch(rest[2:].partition("/")[0]):
        return True
    # A dropped character inside the address; after its `#` (`#semver:>=1 <2`) it changes no host.
    written = address.strip().partition("#")[0]
    start = written.find(scheme)
    return start < 0 or bool(_DROPPED.search(written, start))
