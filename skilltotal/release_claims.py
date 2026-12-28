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
from pathlib import Path
from typing import NamedTuple

from skilltotal import jsonc
from skilltotal.collector import SourceContext, classify_source
from skilltotal.file_index import FileIndex, IndexedFile, is_regular_file, neutralize_hidden
from skilltotal.models import NeedsReview

MANIFEST_NAMES_ANOTHER_VERSION = "Manifest names another version than the registry"
MANIFEST_NAMES_ANOTHER_PACKAGE = "Manifest names another package than the registry"
SEVERAL_MANIFESTS = "Several files could be the package's manifest"
VERSION_NOT_READ = "Version in the package metadata not read"

# Larger than the index reads: padding a manifest must not keep the comparison from being made.
_MAX_MANIFEST_BYTES = 8 * 1024 * 1024
# Core metadata is read only so far. Build tools write the version on its second or third line, and
# millions of header lines pack into a few kilobytes of wheel.
_MAX_METADATA_BYTES = 64 * 1024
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
                               max_bytes=_MAX_MANIFEST_BYTES, line_index=False)[0]


def _claim(f: IndexedFile, value: str, m: re.Match[str] | None) -> _Claim:
    # Counted here: a list of where every line starts costs seconds on megabytes of blank lines.
    return _Claim(f.relpath, f.text.count("\n", 0, m.start()) + 1 if m else None, value)


def _json_object(f: IndexedFile) -> dict:
    """A ``package.json``, read as the collector reads it; {} when it is no JSON object."""
    try:
        data = jsonc.loads(f.text)
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _json_claim(f: IndexedFile, data: dict, key: str) -> _Claim | None:
    value = data.get(key)
    if not isinstance(value, str) or not value.strip():
        return None
    written = re.escape(json.dumps(value, ensure_ascii=False))
    return _claim(f, value, f.json_search(rf'"{key}"\s*:\s*{written}')
                  or f.json_search(rf'"{key}"\s*:'))


_PROJECT_HEADER = re.compile(r"^[^\S\n]*\[[^\S\n]*project[^\S\n]*\]", re.MULTILINE)
_TABLE_HEADER = re.compile(r"^[^\S\n]*\[", re.MULTILINE)
_PROJECT_VERSION = re.compile(
    r"""^[^\S\n]*["']?version["']?[^\S\n]*=[^\S\n]*(?:"([^"\n]+)"|'([^'\n]+)')""", re.MULTILINE)
_HEADER_NAME = re.compile(r"([!-9;-~]*):")


def _pyproject_version(f: IndexedFile) -> _Claim | None:
    header = _PROJECT_HEADER.search(f.text)
    if header is None:
        return None
    end = _TABLE_HEADER.search(f.text, header.end())
    m = _PROJECT_VERSION.search(f.text, header.end(), end.start() if end else len(f.text))
    return _claim(f, m[1] or m[2], m) if m else None


def _metadata_version(root: Path, relpath: str) -> _Claim | None:
    """The version in an sdist's ``PKG-INFO`` or a wheel's ``METADATA``, read line by line the way
    the email parser of the installers does: the first ``Version:`` counts, with the lines folded
    under it (one of spaces alone is such a line), and a line that is no header ends the search.
    ``value`` is "" when the first ``_MAX_METADATA_BYTES`` do not settle it."""
    if not is_regular_file(root / relpath):
        return None
    try:
        with (root / relpath).open("rb") as handle:
            raw = handle.read(_MAX_METADATA_BYTES + 1)
    except OSError:
        return None
    cut = len(raw) > _MAX_METADATA_BYTES
    if cut:  # the last line may be half a line: not judged
        raw = raw[:_MAX_METADATA_BYTES]
        raw = raw[: max(raw.rfind(b"\n"), raw.rfind(b"\r")) + 1]
    text = raw.decode("utf-8", errors="replace").removeprefix("\ufeff")
    found: list[str] = []
    at = 0
    for number, line in enumerate(io.StringIO(text, newline=""), start=1):
        if line[0] in " \t":
            if found:
                found.append(line)
            continue
        if found:
            break
        header = _HEADER_NAME.match(line)
        if header is None and not line.startswith("From "):
            return None
        if header is not None and header[1].lower() == "version":
            found, at = [line[header.end():]], number
    else:
        if cut:
            return _Claim(relpath, None, "")
    value = "".join(found).strip()
    return _Claim(relpath, at, value) if value else None


def _dist_infos(root: Path, name: str, version: str) -> list[str]:
    """The ``*.dist-info`` folders at the top of a wheel, the one that describes ``name`` at
    ``version`` first. pip minds the letter case of the suffix, and refuses two."""
    try:
        found = sorted(p.name for p in root.iterdir() if p.name.endswith(".dist-info"))
    except OSError:
        return []

    def normalized(text: str) -> str:
        return re.sub(r"[-_.]+", "-", text).lower()

    own = normalized(name) + "-"

    def rank(folder: str) -> tuple[bool, bool]:
        release = folder.removesuffix(".dist-info").rpartition("-")[2]
        return not normalized(folder).startswith(own), not same_version("pypi", release, version)

    return sorted(found, key=rank)


def _python_versions(root: Path, dist_info: str | None) -> Iterator[_Claim | None]:
    """The version in each file a Python distribution states it in. A ``package.json`` beside them
    is the project's JavaScript part, with a version of its own."""
    f = _read(root, "pyproject.toml")
    if f is not None:
        yield _pyproject_version(f)
    yield _metadata_version(root, "PKG-INFO")
    if root.name.endswith(".dist-info"):  # a wheel of nothing else: its one folder is the root
        yield _metadata_version(root, "METADATA")
    if dist_info is not None:
        yield _metadata_version(root, f"{dist_info}/METADATA")


def _npm_manifests(root: Path, archive_top: bool) -> list[str]:
    """The files that can be the package's manifest, the likeliest first: the one at the root, or,
    at the top of a tarball with more there than one folder, the one in each folder as well
    (``FileIndex.registry_release_of``). npm packs into ``package/``."""
    if not archive_top:
        return ["package.json"]
    try:
        names = sorted((p.name for p in root.iterdir()), key=lambda n: (n != "package", n))
    except OSError:
        names = []
    paths = [*(f"{name}/package.json" for name in names), "package.json"]
    return [path for path in paths if is_regular_file(root / path)]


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


def _several_note(paths: list[str], compared: int) -> NeedsReview:
    return NeedsReview(
        category="source", title=SEVERAL_MANIFESTS,
        reason=(f"The archive holds {len(paths)} files an installer could take for the package's "
                f"manifest, {_shown(paths[0])} and {_shown(paths[1])} among them. An ordinary "
                f"package has one. Compared with the registry: {compared} of them."),
        file=paths[0], line=None)


def _within_budget(root: Path, paths: list[str]) -> list[IndexedFile]:
    """``paths`` read in order while they stay under ``_MAX_MANIFEST_BYTES`` together."""
    out: list[IndexedFile] = []
    left = _MAX_MANIFEST_BYTES
    for path in paths:
        try:
            left -= (root / path).stat().st_size
        except OSError:
            continue
        if left < 0:
            break
        f = _read(root, path)
        if f is not None:
            out.append(f)
    return out


def release_claim_notes(ctx: SourceContext) -> list[NeedsReview]:
    """Notes on a registry package whose manifest names another version or, for npm and editor
    extensions, another package than the registry served, and on one with several files that could
    be its manifest. Nothing for any other source: no registry answered for it, so there is nothing
    to compare with."""
    component, root = ctx.component, ctx.root
    kind = classify_source(component.source)
    names: list[_Claim | None] = []
    notes = []
    if kind == "pypi":
        folders = _dist_infos(root, component.name, component.version)
        versions = list(_python_versions(root, folders[0] if folders else None))
        if component.archive_top and len(folders) > 1:
            notes.append(_several_note([f"{d}/METADATA" for d in folders], 1))
    elif kind in ("npm", "vscode", "openvsx"):
        if kind == "npm":
            paths = _npm_manifests(root, component.archive_top)
        else:
            # An editor installs the `extension/` folder and nothing beside it.
            paths = ["extension/package.json" if component.archive_top else "package.json"]
        manifests = _within_budget(root, paths)
        read = [(f, _json_object(f)) for f in manifests]
        names = [_json_claim(f, data, "name") for f, data in read]
        versions = [_json_claim(f, data, "version") for f, data in read]
        if len(paths) > 1:
            notes.append(_several_note(paths, len(manifests)))
    else:
        return []
    name = next((n for n in names if n is not None and n.value.strip() != component.name), None)
    if name is not None:
        notes.append(_note(MANIFEST_NAMES_ANOTHER_PACKAGE, "package", name, component.name))
    other = next((v for v in versions if v is not None and v.value
                  and not same_version(kind, v.value, component.version)), None)
    if other is not None:
        notes.append(_note(MANIFEST_NAMES_ANOTHER_VERSION, "version", other, component.version))
    unread = next((v for v in versions if v is not None and not v.value), None)
    if unread is not None:
        notes.append(NeedsReview(
            category="source", title=VERSION_NOT_READ,
            reason=(f"The first {_MAX_METADATA_BYTES // 1024} KB of the package metadata do not "
                    "settle which version it names, so it was not compared with the version the "
                    "registry served. Build tools write the version on the first lines."),
            file=unread.file, line=None))
    return notes
