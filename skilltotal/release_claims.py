"""What a downloaded package's own manifest says its name and version are, against the registry.

The registry resolves ``npm:x`` / ``pypi:x`` / ``vscode:p.x`` / ``openvsx:p.x`` to one release, and
that is the release a report is about. The package's manifest is written by its author and can name
another one. The report keeps the registry's answer; a manifest that differs gets a ``needs_review``
note, which never affects the score. The note quotes both values and claims no intent.

Two spellings of one version (``1.0`` and ``1.0.0`` on PyPI, a ``v`` prefix, letter case, build
metadata the registry drops) are the same version here.
"""

from __future__ import annotations

import io
import json
import re
from collections.abc import Iterator
from email.parser import HeaderParser
from itertools import takewhile
from pathlib import Path
from typing import NamedTuple

from skilltotal import jsonc
from skilltotal.collector import SourceContext, classify_source, vscode_extension_package
from skilltotal.file_index import FileIndex, IndexedFile, is_regular_file, neutralize_hidden
from skilltotal.models import NeedsReview

MANIFEST_NAMES_ANOTHER_VERSION = "Manifest names another version than the registry"
MANIFEST_NAMES_ANOTHER_PACKAGE = "Manifest names another package than the registry"

# Larger than the index reads: padding a manifest must not keep the comparison from being made.
_MAX_MANIFEST_BYTES = 8 * 1024 * 1024
_MAX_SHOWN = 80
_MAX_VERSION = 200  # a longer text is no version: compared as it is written


class _Claim(NamedTuple):
    file: str
    line: int | None
    value: str


# PEP 440, with every spelling it accepts for one version.
_PEP440 = re.compile(
    r"v?(?:(?P<epoch>[0-9]+)!)?(?P<release>[0-9]+(?:\.[0-9]+)*)"
    r"(?:[-_.]?(?P<pre>alpha|beta|preview|pre|rc|a|b|c)[-_.]?(?P<pre_n>[0-9]+)?)?"
    r"(?:-(?P<post_n1>[0-9]+)|[-_.]?(?P<post>post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?)?"
    r"(?:[-_.]?(?P<dev>dev)[-_.]?(?P<dev_n>[0-9]+)?)?"
    r"(?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?")
_PRE_SPELLINGS = {"alpha": "a", "beta": "b", "c": "rc", "pre": "rc", "preview": "rc"}
# A semantic version as npm reads it loosely, without the build metadata: npm drops that.
_SEMVER = re.compile(
    r"[=v\s]*([0-9]+)\.([0-9]+)\.([0-9]+)(?:-?([0-9a-z-][0-9a-z.-]*))?(?:\+[0-9a-z.-]*)?")


def _number(digits: str | None) -> str:
    """Digits without leading zeros (as text: ``int`` refuses a run of thousands of them)."""
    return (digits or "").lstrip("0") or "0"


def _pep440_key(version: str) -> tuple[tuple, str] | None:
    """What identifies a PyPI version, and its local label ("" without one); None for a text that
    is no version."""
    m = _PEP440.fullmatch(version)
    if m is None:
        return None
    release = [_number(part) for part in m["release"].split(".")]
    while len(release) > 1 and release[-1] == "0":
        release.pop()
    pre = (_PRE_SPELLINGS.get(m["pre"], m["pre"]), _number(m["pre_n"])) if m["pre"] else None
    post = _number(m["post_n1"] or m["post_n2"]) if m["post_n1"] or m["post"] else None
    dev = _number(m["dev_n"]) if m["dev"] else None
    local = ".".join(_number(part) if part.isdigit() else part
                     for part in re.split(r"[-_.]", m["local"])) if m["local"] else ""
    return (_number(m["epoch"]), tuple(release), pre, post, dev), local


def _semver_key(version: str) -> tuple | None:
    m = _SEMVER.fullmatch(version)
    return (*(_number(part) for part in m.groups()[:3]), m[4]) if m else None


def same_version(kind: str, one: str, other: str) -> bool:
    """Whether two texts name the same version of a ``kind`` ("npm", "pypi", ...) release."""
    one, other = one.strip().lower(), other.strip().lower()
    if one == other:
        return True
    if max(len(one), len(other)) > _MAX_VERSION:
        return False
    if kind != "pypi":
        key = _semver_key(one)
        return key is not None and key == _semver_key(other)
    a, b = _pep440_key(one), _pep440_key(other)
    if a is None or b is None or a[0] != b[0]:
        return False
    # PyPI takes no local label (`1.0+cu118`), so a label on one side alone tells nothing apart.
    return a[1] == b[1] or not a[1] or not b[1]


def _read(root: Path, relpath: str) -> IndexedFile | None:
    if not is_regular_file(root / relpath):
        return None
    return FileIndex.read_file(root, relpath, keep_minified=True,
                               max_bytes=_MAX_MANIFEST_BYTES)[0]


def _claim(f: IndexedFile, value: str, m: re.Match[str] | None) -> _Claim:
    return _Claim(f.relpath, f.evidence_for_span(*m.span()).line_start if m else None, value)


def _json_claim(f: IndexedFile, key: str) -> _Claim | None:
    """The top-level ``key`` of a ``package.json``, read as the collector reads it."""
    try:
        data = jsonc.loads(f.text)
    except ValueError:
        return None
    value = data.get(key) if isinstance(data, dict) else None
    if not isinstance(value, str) or not value.strip():
        return None
    written = re.escape(json.dumps(value, ensure_ascii=False))
    return _claim(f, value, f.json_search(rf'"{key}"\s*:\s*{written}')
                  or f.json_search(rf'"{key}"\s*:'))


_PROJECT_HEADER = re.compile(r"^[^\S\n]*\[[^\S\n]*project[^\S\n]*\]", re.MULTILINE)
_TABLE_HEADER = re.compile(r"^[^\S\n]*\[", re.MULTILINE)
_PROJECT_VERSION = re.compile(
    r"""^[^\S\n]*["']?version["']?[^\S\n]*=[^\S\n]*(?:"([^"\n]+)"|'([^'\n]+)')""", re.MULTILINE)
# A line the email parser takes for a header or for more of the one above; any other ends them.
_HEADER_LINE = re.compile(r"[!-9;-~]*:|[ \t]|From ")
_VERSION_HEADER = re.compile(r"^Version:", re.MULTILINE | re.IGNORECASE)


def _pyproject_version(f: IndexedFile) -> _Claim | None:
    header = _PROJECT_HEADER.search(f.text)
    if header is None:
        return None
    end = _TABLE_HEADER.search(f.text, header.end())
    m = _PROJECT_VERSION.search(f.text, header.end(), end.start() if end else len(f.text))
    return _claim(f, m[1] or m[2], m) if m else None


def _metadata_version(f: IndexedFile) -> _Claim | None:
    """The version in an sdist's ``PKG-INFO`` or a wheel's ``METADATA``, by the parser installers
    read these files with, so a line it reads past (a header folded onto a line of spaces) or
    stops at does the same here."""
    # Without the README after the headers: the parser would only split it into lines.
    headers = "".join(takewhile(_HEADER_LINE.match, io.StringIO(f.text, newline="")))
    value = str(HeaderParser().parsestr(headers).get("Version", "")).strip()
    return _claim(f, value, _VERSION_HEADER.search(f.text)) if value else None


def _dist_info(root: Path, name: str) -> str | None:
    """The one ``*.dist-info`` folder at the root that describes the package ``name``. A wheel has
    exactly one (installers refuse a second), so no more is read however many there are."""
    try:
        found = sorted(p.name for p in root.iterdir() if p.name.lower().endswith(".dist-info"))
    except OSError:
        return None

    def normalized(text: str) -> str:
        return re.sub(r"[-_.]+", "-", text).lower()

    own = normalized(name) + "-"
    return next((d for d in found if normalized(d).startswith(own)), found[0] if found else None)


def _python_versions(root: Path, name: str) -> Iterator[_Claim | None]:
    """The version in each file the Python distribution ``name`` states it in. A ``package.json``
    beside them is the project's JavaScript part, with a version of its own."""
    f = _read(root, "pyproject.toml")
    if f is not None:
        yield _pyproject_version(f)
    wheel = _dist_info(root, name)
    for relpath in ("PKG-INFO", *([f"{wheel}/METADATA"] if wheel else [])):
        f = _read(root, relpath)
        if f is not None:
            yield _metadata_version(f)


def _npm_manifest(root: Path) -> str:
    """The package's manifest: at the root, or in a folder when the tarball holds several (npm
    drops the first folder of every path; it packs into ``package/``)."""
    if is_regular_file(root / "package.json"):
        return "package.json"
    try:
        folders = sorted((p.name for p in root.iterdir()), key=lambda n: (n != "package", n))
    except OSError:
        folders = []
    inside = (f"{name}/package.json" for name in folders)
    return next((path for path in inside if is_regular_file(root / path)), "package.json")


def _shown(value: str) -> str:
    """A manifest's text as part of one line of a note."""
    text = neutralize_hidden(" ".join(value[: 4 * _MAX_SHOWN].split()))
    return text if len(text) <= _MAX_SHOWN else text[: _MAX_SHOWN - 3] + "..."


def _note(title: str, what: str, claim: _Claim, served: str) -> NeedsReview:
    return NeedsReview(
        category="source", title=title,
        reason=(f"The package's manifest names {what} {_shown(claim.value)}; the registry served "
                f"{_shown(served)}. This report is about the release the registry served."),
        file=claim.file, line=claim.line)


def release_claim_notes(ctx: SourceContext) -> list[NeedsReview]:
    """Notes on a registry package whose manifest names another version or, for npm and editor
    extensions, another package than the registry served. Nothing for any other source: no
    registry answered for it, so there is nothing to compare with."""
    component = ctx.component
    kind = classify_source(component.source)
    name: _Claim | None = None
    if kind == "pypi":
        versions = list(_python_versions(ctx.root, component.name))
    elif kind in ("npm", "vscode", "openvsx"):
        if kind == "npm":
            manifest = _npm_manifest(ctx.root)
        else:
            inner = vscode_extension_package(ctx.root) not in (None, ctx.root)
            manifest = "extension/package.json" if inner else "package.json"
        f = _read(ctx.root, manifest)
        if f is None:
            return []
        name, versions = _json_claim(f, "name"), [_json_claim(f, "version")]
    else:
        return []
    notes = []
    if name is not None and name.value.strip() != component.name:
        notes.append(_note(MANIFEST_NAMES_ANOTHER_PACKAGE, "package", name, component.name))
    other = next((v for v in versions
                  if v is not None and not same_version(kind, v.value, component.version)), None)
    if other is not None:
        notes.append(_note(MANIFEST_NAMES_ANOTHER_VERSION, "version", other, component.version))
    return notes
