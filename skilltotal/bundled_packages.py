"""JavaScript a component carries in its own ``node_modules``, read for malicious indicators only.

The index walk passes ``node_modules`` over: it holds other people's code, and judging a component
by what its dependencies can do said nothing about the component. That also made it the place to
hide a loader: a skill's script imports a small package committed beside it, and the scan read the
script and not the package. Two sets of files are read here:

* what the component's own scripts load by a package name (``import x from "helper"``, the name in
  a constant), and what those files load in turn;
* in a skill, a plugin or an MCP server repository, the packages committed under ``node_modules``:
  those a script names first, then those no manifest or lockfile declares, small before large. An
  honest skill commits few of them or none, and nothing vouches for one that nothing declares.

They are other people's code still, so the engine keeps only malicious indicators from them: that
a YAML parser reads files is no news about the skill. Everything is bounded; what is past a bound
is left to the coverage note. Parsing only: nothing is run.
"""

from __future__ import annotations

import os
import posixpath
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from skilltotal import bounded_json
from skilltotal.file_index import (
    MAX_FILE_BYTES,
    FileIndex,
    IndexedFile,
    _is_minified,
    _matches_any,
    is_data_corpus_path,
    is_example_path,
    is_link,
    is_regular_file,
    is_test_path,
    walk_files,
)
from skilltotal.loaded_code import (
    BARE_MODULE,
    LOADING_SUFFIXES,
    MODULE_SUFFIXES,
    RELATIVE_MODULE,
    bundled_module_file,
    loads_written_out,
    module_file,
)

JS_SUFFIXES = frozenset({".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"})
_CODE = (".js", ".cjs", ".mjs")
_FOLDER = "node_modules"
# How much of the bundled packages one scan reads, on top of the component's own files.
MAX_BUNDLED_FILES = 300
MAX_BUNDLED_BYTES = 4 * 1024 * 1024
# How many packages, and files of one package, are looked at to decide what to read.
_MAX_PACKAGES = 2_000
_MAX_PACKAGE_FILES = 400
_LOCKFILES = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock")
_DEPENDENCY_KEYS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies",
                    "bundledDependencies", "bundleDependencies")
# A string literal long enough to be a blob and nothing else.
_BLOB = re.compile(r"[A-Za-z0-9+/=_-]{400,}")
_PACKAGE_WORD = re.compile(r"[\w.-]{2,100}")


@dataclass
class BundledCode:
    files: list[IndexedFile] = field(default_factory=list)
    # Files the component's scripts load that were not read, and packages left partly unread.
    unread: list[str] = field(default_factory=list)
    packages: int = 0
    packages_read: int = 0


@dataclass
class _Package:
    name: str
    folder: str  # relative to the component
    declared: bool
    named: bool = False
    files: list[tuple[str, int]] = field(default_factory=list)
    complete: bool = True

    @property
    def size(self) -> int:
        return sum(size for _, size in self.files)


def carries_blob(name: str, text: str) -> bool:
    """True when ``text`` looks minified only because of the encoded data in it: ordinary lines
    around one long literal are code a reader can check, and the shape a loader has."""
    return _is_minified(name, text) and not _is_minified(name, _BLOB.sub("", text))


def is_real_bundle(name: str, text: str) -> bool:
    """True for a minified library bundle: long lines of code, not one long literal."""
    return _is_minified(name, text) and not carries_blob(name, text)


def _is_fixture(relpath: str) -> bool:
    return is_test_path(relpath) or is_example_path(relpath) or is_data_corpus_path(relpath)


def _read(base: Path, relpath: str) -> tuple[IndexedFile | None, bool]:
    """The file read whatever its shape, and whether it is there but could not be read."""
    f, why = FileIndex.read_file(base, relpath, keep_minified=True)
    return f, f is None and why in ("large", "unreadable", "binary")


class _Reader:
    def __init__(self, index: FileIndex, folders: Iterable[str] = ()) -> None:
        # The packages there are, so that an import of any other name looks nothing up on disk.
        self.names = {name for d in folders for name in _package_names(index.root / d)}
        self.resolved: dict[tuple[str, str], Path | None] = {}
        self.index = index
        self.base = index.root.resolve()
        self.known = {f.relpath for f in index.files}
        self.out = BundledCode()
        self.bytes = 0

    def full(self, size: int = 0) -> bool:
        return (len(self.out.files) >= MAX_BUNDLED_FILES
                or self.bytes + size > MAX_BUNDLED_BYTES)

    def take(self, relpath: str, *, loaded: bool) -> IndexedFile | None:
        """Read ``relpath`` within the bounds. One a script loads is reported when it is not."""
        if relpath in self.known:
            return None
        self.known.add(relpath)
        if self.index.exclude and _matches_any(relpath, self.index.exclude):
            if loaded:
                self.out.unread.append(relpath)
            return None
        try:
            size = (self.base / relpath).stat().st_size
        except OSError:
            return None
        if self.full(min(size, MAX_FILE_BYTES)):
            if loaded:
                self.out.unread.append(relpath)
            return None
        f, failed = _read(self.base, relpath)
        if f is None:
            if failed and loaded:
                self.out.unread.append(relpath)
            return None
        self.bytes += len(f.text)
        self.out.files.append(f)
        return f

    def package_file(self, f: IndexedFile, folder: Path, spec: str) -> Path | None:
        name = "/".join(spec.split("/")[: 2 if spec.startswith("@") else 1])
        # A package may hold a `node_modules` of its own, which is not in ``names``.
        if name not in self.names and f"{name}.js" not in self.names and (
                _FOLDER not in f.relpath.split("/")):
            return None
        key = (posixpath.dirname(f.relpath), spec)
        if key not in self.resolved:
            self.resolved[key] = _package_file(self.base, folder, spec)
        return self.resolved[key]

    def follow(self, start: Iterable[IndexedFile]) -> None:
        """Read what ``start`` loads from ``node_modules``, and what those files load."""
        queue = list(start)
        while queue:
            f = queue.pop(0)
            folder = f.path.parent if f.path.is_absolute() else self.base / f.path.parent
            text = loads_written_out(f)
            targets: list[Path | None] = []
            seen: set[str] = set()
            for m in BARE_MODULE.finditer(text):
                spec = m.group(2)
                if spec in seen or spec.startswith("node:"):
                    continue
                seen.add(spec)
                targets.append(self.package_file(f, folder, spec))
            if _FOLDER in f.relpath.split("/"):
                targets += [
                    module_file(self.base, folder, m.group(2), MODULE_SUFFIXES)
                    for m in RELATIVE_MODULE.finditer(text)
                ]
            for target in targets:
                if target is None or target.suffix.lower() not in LOADING_SUFFIXES | {".node"}:
                    continue
                relpath = target.relative_to(self.base).as_posix()
                if _FOLDER not in relpath.split("/"):
                    continue
                read = self.take(relpath, loaded=True)
                if read is not None:
                    queue.append(read)


def _package_file(base: Path, folder: Path, spec: str) -> Path | None:
    """The file ``import spec`` loads from a ``node_modules`` inside the component, through the
    package's ``exports`` when its ``main`` does not lead to one."""
    found = bundled_module_file(base, folder, spec)
    if found is not None:
        return found
    parts = spec.split("/")
    name = "/".join(parts[:2] if spec.startswith("@") else parts[:1])
    inner = spec[len(name):].strip("/")
    while True:
        package = folder / _FOLDER / name
        manifest = package / "package.json"
        if is_regular_file(manifest) and not is_link(package):
            for path in _exported(manifest, inner):
                target = module_file(base, package, path)
                if target is not None:
                    return target
        if folder == base or base not in folder.parents:
            return None
        folder = folder.parent


def _exported(manifest: Path, inner: str) -> list[str]:
    try:
        data = bounded_json.loads(manifest.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return []
    if not isinstance(data, dict):
        return []
    exports = data.get("exports")
    if isinstance(exports, dict) and any(str(k).startswith(".") for k in exports):
        exports = exports.get(f"./{inner}" if inner else ".")
    elif inner:
        return []
    found = [] if inner else [data.get("module")]
    stack = [exports]
    while stack and len(found) < 50:
        item = stack.pop(0)
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
        else:
            found.append(item)
    return [p if p.startswith(".") else f"./{p}" for p in found if isinstance(p, str) and p]


def _packages(base: Path, folders: list[str], own: list[IndexedFile]) -> Iterator[_Package]:
    """The packages committed directly under each of ``folders`` (``node_modules``)."""
    written: set[str] = set()
    for f in own:
        written.update(_PACKAGE_WORD.findall(f.text))
    count = 0
    for folder in folders:
        declared = _declared(base, posixpath.dirname(folder))
        for name in _package_names(base / folder):
            count += 1
            if count > _MAX_PACKAGES:
                return
            package = _Package(name, f"{folder}/{name}", name in declared)
            package.named = name.rsplit("/", 1)[-1] in written
            _list_files(base, package)
            if package.files or not package.complete:
                yield package


def _package_names(folder: Path) -> Iterator[str]:
    for name in _entries(folder):
        if name.startswith("."):
            continue
        if name.startswith("@"):
            yield from (f"{name}/{inner}" for inner in _entries(folder / name))
        else:
            yield name


def _entries(folder: Path) -> list[str]:
    try:
        with os.scandir(folder) as listing:
            return sorted(e.name for e in listing if not is_link(Path(e.path)))
    except OSError:
        return []


def _list_files(base: Path, package: _Package) -> None:
    root = base / package.folder
    if root.suffix.lower() in _CODE and is_regular_file(root):
        found: Iterable[Path] = [root]  # `node_modules/helper.js`, which Node loads by name too
    elif root.is_dir():
        found = walk_files(root)
    else:
        return
    for k, path in enumerate(found):
        if k >= _MAX_PACKAGE_FILES:
            package.complete = False
            return
        if path.suffix.lower() not in _CODE:
            continue
        inside = path.relative_to(root).as_posix() if path != root else path.name
        if is_test_path(inside):
            continue
        try:
            package.files.append((path.relative_to(base).as_posix(), path.stat().st_size))
        except OSError:
            package.complete = False


def _declared(base: Path, folder: str) -> set[str]:
    """The package names the manifests and lockfiles beside ``node_modules`` (and above it in the
    component) declare. The one inside ``node_modules`` itself vouches for nothing."""
    names: set[str] = set()
    while True:
        here = base / folder if folder else base
        manifest = here / "package.json"
        if is_regular_file(manifest):
            try:
                data = bounded_json.loads(manifest.read_text(encoding="utf-8", errors="replace"))
            except (OSError, ValueError):
                data = None
            for key in _DEPENDENCY_KEYS if isinstance(data, dict) else ():
                value = data.get(key)
                if isinstance(value, (dict, list)):
                    names.update(str(k) for k in value)
        for lockfile in _LOCKFILES:
            path = here / lockfile
            try:
                if not is_regular_file(path) or path.stat().st_size > 4 * MAX_FILE_BYTES:
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            names.update(re.findall(r"node_modules/((?:@[\w.-]{1,100}/)?[\w.-]{1,100})\"", text))
            names.update(re.findall(
                r"(?m)^[ ]{0,4}[\"']?/?((?:@[\w.-]{1,100}/)?[\w.-]{1,100})@", text))
        if not folder:
            return names
        folder = posixpath.dirname(folder)


def bundled_code(index: FileIndex, *, every_package: bool) -> BundledCode:
    """The files to read for malicious indicators only (see the module docstring).
    ``every_package``: the component is a skill, a plugin or an MCP server, so the packages it
    commits are looked at whether or not a script is seen to load them."""
    folders = [rel for rel, _ in index.skipped_dirs if posixpath.basename(rel) == _FOLDER]
    reader = _Reader(index, folders)
    own = [f for f in index.files if f.suffix in JS_SUFFIXES and not _is_fixture(f.relpath)]
    # The component's own files set aside as minified only for the data in them.
    for relpath in index.minified:
        if _is_fixture(relpath) or reader.full():
            continue
        f, _ = _read(reader.base, relpath)
        if f is not None and carries_blob(f.name, f.text):
            reader.known.add(relpath)
            reader.bytes += len(f.text)
            reader.out.files.append(f)
            own.append(f)
    if not folders:
        return reader.out
    reader.follow(own)
    if every_package:
        packages = list(_packages(
            reader.base, [d for d in folders if not _is_fixture(f"{d}/x.js")], own))
        packages.sort(key=lambda p: (not p.named, p.declared, p.size, p.folder))
        reader.out.packages = len(packages)
        for package in packages:
            complete = package.complete
            # The entry files first: a large package is read as far as the bounds go.
            for relpath, size in sorted(
                    package.files, key=lambda f: (f[0].count("/"), "index." not in f[0], f)):
                if relpath in reader.known:
                    continue
                if reader.full(size) or size > MAX_FILE_BYTES:
                    complete = False
                    continue
                f = reader.take(relpath, loaded=False)
                complete = complete and f is not None
            reader.out.packages_read += complete
    reader.out.unread = sorted(set(reader.out.unread))
    return reader.out
