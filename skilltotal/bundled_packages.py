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
a YAML parser reads files is no news about the skill. A file loaded as code is read as JavaScript
whatever it is called, as Node does (``require("./core.dat")``). Everything is bounded, and what is
past a bound is named (``unread``, ``undeclared_unread``). Parsing only: nothing is run.
"""

from __future__ import annotations

import os
import posixpath
import re
from collections import deque
from collections.abc import Collection, Iterable, Iterator
from dataclasses import dataclass, field
from itertools import islice
from pathlib import Path

from skilltotal import jsonc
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
    MODULE_SUFFIXES,
    RELATIVE_MODULE,
    TS_MODULE_SUFFIXES,
    loads_written_out,
    module_files,
)
from skilltotal.untrusted_path import inside_by_name, path_is_dir

JS_SUFFIXES = frozenset({".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"})
_TYPESCRIPT = frozenset({".ts", ".tsx", ".mts", ".cts"})
_DECLARATIONS = (".d.ts", ".d.mts", ".d.cts")
_FOLDER = "node_modules"
# How much of the bundled packages one scan reads, on top of the component's own files.
MAX_BUNDLED_FILES = 300
MAX_BUNDLED_BYTES = 4 * 1024 * 1024
# How many packages, and files of one package, are looked at to decide what to read.
_MAX_PACKAGES = 2_000
_MAX_PACKAGE_FILES = 400
# How many module names are looked up on disk, and parts of one `exports` map read.
_MAX_LOOKUPS = 2_000
_MAX_EXPORTS = 2_000
_PNPM = ".pnpm"
_NEEDS = ("dependencies", "optionalDependencies", "peerDependencies")
_LOCKFILES = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock")
_DEPENDENCY_KEYS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies",
                    "bundledDependencies", "bundleDependencies")
# A string literal long enough to be a blob and nothing else.
_BLOB = re.compile(r"[A-Za-z0-9+/=_-]{400,}")
_PACKAGE_WORD = re.compile(r"[\w.-]{2,100}")


@dataclass
class BundledCode:
    files: list[IndexedFile] = field(default_factory=list)
    # What the component's code loads from `node_modules` that was not read.
    unread: list[str] = field(default_factory=list)
    # Files of the component outside `node_modules` that the bundled code loads.
    outside: set[str] = field(default_factory=set)
    packages: int = 0
    packages_read: int = 0
    # Packages nothing declares with code that was not read (the walk's own limit counts as one).
    undeclared_unread: list[str] = field(default_factory=list)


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


def _read(base: Path, relpath: str) -> IndexedFile | None:
    """The file read whatever its shape, as JavaScript unless its name says TypeScript."""
    f, _ = FileIndex.read_file(base, relpath, keep_minified=True)
    return None if f is None else _as_code(f)


def _as_code(f: IndexedFile) -> IndexedFile:
    if f.path.suffix.lower() in JS_SUFFIXES:
        return f
    return IndexedFile(path=f.path, relpath=f.relpath, text=f.text, _line_starts=f._line_starts,
                       run_as=".js")


def _runs_as_code(name: str) -> bool:
    """Whether Node runs a file loaded under ``name``: everything but data and type declarations.
    An unknown suffix is JavaScript to it."""
    name = name.lower()
    return not name.endswith((".json", *_DECLARATIONS))


def _split_name(spec: str) -> tuple[str, str]:
    """The package ``spec`` names and the path in it. Node joins the text to ``node_modules`` as a
    path, so ``@a//b`` and ``gone/../@a/b`` load ``@a/b``."""
    parts = posixpath.normpath(spec).split("/")
    k = 2 if parts[0].startswith("@") else 1
    return "/".join(parts[:k]), "/".join(parts[k:])


class PackageReader:
    """Reads the bundled packages of one component. ``start`` may be called again when the files
    of the component grew: what was looked up stays known, and the bounds are for all of it."""

    def __init__(self, index: FileIndex) -> None:
        self.folders = folders = [
            rel for rel, _ in index.skipped_dirs if posixpath.basename(rel) == _FOLDER]
        self.started: list[IndexedFile] = []
        self._begun: set[str] = set()
        self._entries: dict[Path, list[tuple[dict, object, bool]]] = {}
        # The packages there are, so that an import of any other name looks nothing up on disk.
        self.names = {name for d in folders for name, _ in _package_names(index.root / d)}
        self.names.update(
            e for d in folders for e in _entries(index.root / d) if e.startswith("."))
        self.found: dict[tuple[Path, str], list[Path]] = {}
        self.has_folder: dict[Path, bool] = {}
        self.manifests: dict[Path, list[dict]] = {}
        self.lookups = 0
        self.index = index
        self.base = index.root.resolve()
        self.own = {f.relpath: f for f in index.files}
        self.known = set(self.own)
        self.out = BundledCode()
        self.bytes = 0

    def start(
        self, index: FileIndex, run: Collection[str] = (), loaded: Collection[str] = ()
    ) -> None:
        """Follow the component's own code. ``run``: files of the component that run wherever they
        are filed (entry points, what bundled code loads), and ``loaded`` those that Node loads as
        modules, whatever their names."""
        for f in index.files:
            if f.relpath not in self.known:
                self.known.add(f.relpath)
                self.own[f.relpath] = f
        new = [f for f in index.files if f.suffix in JS_SUFFIXES and f.relpath not in self._begun
               and (f.relpath in run or not _is_fixture(f.relpath))]
        # The component's own files set aside as minified only for the data in them.
        for relpath in index.minified:
            if relpath in self._begun or self.full() or (
                    _is_fixture(relpath) and relpath not in run):
                continue
            self._begun.add(relpath)
            f = _read(self.base, relpath)
            if f is not None and carries_blob(f.name, f.text):
                self.known.add(relpath)
                self.keep(f)
                new.append(f)
        self._begun.update(f.relpath for f in new)
        self.started += new
        renamed: deque[IndexedFile] = deque()
        for relpath in sorted(loaded):
            self.under_another_name(relpath, renamed)
        self.follow([*new, *renamed])

    def finish(self, *, every_package: bool) -> BundledCode:
        """``every_package``: the component is a skill, a plugin or an MCP server, so the packages
        it commits are looked at whether or not a script is seen to load them."""
        if every_package and self.folders:
            packages = list(_packages(
                self.base, [d for d in self.folders if not _is_fixture(f"{d}/x.js")],
                self.started))
            _read_packages(self, packages)
        self.out.unread = sorted(set(self.out.unread))
        return self.out

    def full(self, size: int = 0) -> bool:
        return (len(self.out.files) >= MAX_BUNDLED_FILES
                or self.bytes + size > MAX_BUNDLED_BYTES)

    def take(self, relpath: str, *, loaded: bool) -> IndexedFile | None:
        """Read ``relpath`` within the bounds. One a script loads is reported when it is not."""
        if relpath in self.known:
            return None
        self.known.add(relpath)
        f = None
        if not (self.index.exclude and _matches_any(relpath, self.index.exclude)):
            try:
                size = (self.base / relpath).stat().st_size
            except OSError:
                size = 0
            if not self.full(min(size, MAX_FILE_BYTES)):
                f = _read(self.base, relpath)
        if f is not None:
            self.keep(f)
        elif loaded:
            self.out.unread.append(relpath)
        return f

    def keep(self, f: IndexedFile) -> None:
        self.bytes += len(f.text)
        self.out.files.append(f)

    # --- where Node finds a module ---------------------------------------------------------------
    def lookup(self, folder: Path, spec: str, suffixes: tuple[str, ...]) -> list[Path]:
        key = (folder, spec)
        if key not in self.found:
            self.lookups += 1
            self.found[key] = module_files(self.base, folder, spec, suffixes)
        return self.found[key]

    def package_files(self, f: IndexedFile, folder: Path, spec: str) -> list[Path]:
        """The file ``import spec`` loads from a ``node_modules`` inside the component, through the
        package's ``exports`` when its ``main`` does not lead to one. When the package's manifest
        can be read in more than one way (``jsonc.readings``), what each of them loads."""
        name, inner = _split_name(spec)
        # A package may hold a `node_modules` of its own, which is not in ``names``.
        if name not in self.names and f"{name}.js" not in self.names and (
                _FOLDER not in f.relpath.split("/")):
            return []
        places = []
        while True:
            modules = folder / _FOLDER
            if modules not in self.has_folder:
                self.has_folder[modules] = path_is_dir(modules)
            if self.has_folder[modules]:
                places.append(modules)
            if folder == self.base or self.base not in folder.parents:
                break
            folder = folder.parent
        found: list[Path] = []
        for modules in places:
            found = self.lookup(modules, spec, MODULE_SUFFIXES)
            if found:
                if inside_by_name(self.base, modules, name) and (
                        len(self.manifest(modules / name)) > 1):
                    found = [*found, *self.exported_files(modules / name, inner)]
                return found
        for modules in places:
            if not inside_by_name(self.base, modules, name):
                return []
            found = self.exported_files(modules / name, inner)
            if found:
                return found
        return []

    def exported_files(self, package: Path, inner: str) -> list[Path]:
        """The first file there is of what each reading of the package's manifest names."""
        files: list[Path] = []
        for paths in self.exported(package, inner):
            for path in paths:
                found = self.lookup(package, path, MODULE_SUFFIXES)
                if found:
                    files += found
                    break
        return files

    def exported(self, package: Path, inner: str) -> Iterator[list[str]]:
        """The files each reading of the package's manifest names for ``inner`` ("" for the
        package itself)."""
        if package not in self._entries:
            self._entries[package] = [
                (data, exports, isinstance(exports, dict) and any(
                    str(k).startswith(".") for k in exports))
                for data in self.manifest(package) for exports in (data.get("exports"),)
            ]
        for data, exports, by_path in self._entries[package]:
            if by_path:
                exports = exports.get(f"./{inner}" if inner else ".")
            elif inner:
                continue
            yield _targets(exports, [] if inner else [data.get("module")])

    def manifest(self, package: Path) -> list[dict]:
        if package not in self.manifests:
            self.manifests[package] = [] if is_link(package) else _json(package / "package.json")
        return self.manifests[package]

    def follow(self, start: Iterable[IndexedFile]) -> None:
        """Read what ``start`` loads from ``node_modules``, and what those files load. What they
        load from elsewhere in the component is named in ``outside``."""
        queue = deque(start)
        while queue:
            f = queue.popleft()
            folder = f.path.parent if f.path.is_absolute() else self.base / f.path.parent
            text = loads_written_out(f)
            bundled = _FOLDER in f.relpath.split("/")
            for spec in dict.fromkeys(m.group(2) for m in BARE_MODULE.finditer(text)):
                if spec.startswith("node:"):
                    continue
                if self.lookups >= _MAX_LOOKUPS:
                    self.past_bound(f"{_FOLDER}/{spec}", spec)
                    continue
                self.loaded(self.package_files(f, folder, spec), queue)
            for spec in dict.fromkeys(m.group(2) for m in RELATIVE_MODULE.finditer(text)):
                joined = posixpath.normpath(posixpath.join(posixpath.dirname(f.relpath), spec))
                if not bundled:
                    self.under_another_name(joined, queue)
                elif self.lookups >= _MAX_LOOKUPS:
                    if joined not in self.known:
                        self.out.unread.append(joined)
                else:
                    self.loaded(self.lookup(
                        folder, spec,
                        TS_MODULE_SUFFIXES if f.suffix in _TYPESCRIPT else MODULE_SUFFIXES), queue)

    def past_bound(self, path: str, spec: str) -> None:
        name, _ = _split_name(spec)
        if name in self.names or f"{name}.js" in self.names:
            self.out.unread.append(path)

    def loaded(self, targets: list[Path], queue: deque[IndexedFile]) -> None:
        for target in targets:
            if not _runs_as_code(target.name):
                continue
            relpath = target.relative_to(self.base).as_posix()
            if _FOLDER not in relpath.split("/"):
                self.out.outside.add(relpath)
                continue
            read = self.take(relpath, loaded=True)
            if read is not None:
                queue.append(read)

    def under_another_name(self, relpath: str, queue: deque[IndexedFile]) -> None:
        """A file of the component that its code loads and whose name is not one of code is read
        here a second time, as the JavaScript it is to Node."""
        f = self.own.get(relpath)
        if f is None or f.suffix in JS_SUFFIXES or not _runs_as_code(f.name):
            return
        del self.own[relpath]
        if self.full(len(f.text)):
            self.out.unread.append(relpath)
            return
        code = _as_code(f)
        self.keep(code)
        queue.append(code)


def _json(path: Path) -> list[dict]:
    """The object in the JSON file, in each way it can be read (``jsonc.objects``); none when it
    is missing, too large or not JSON."""
    try:
        if not is_regular_file(path) or path.stat().st_size > MAX_FILE_BYTES:
            return []
        return jsonc.objects(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return []


def _targets(exports: object, found: list[object]) -> list[str]:
    """``found`` and the paths in one entry of an ``exports`` map, whatever the conditions."""
    items = deque([exports])
    for _ in range(_MAX_EXPORTS):
        if not items or len(found) >= 50:
            break
        item = items.popleft()
        if isinstance(item, dict):
            items.extend(islice(item.values(), _MAX_EXPORTS))
        elif isinstance(item, list):
            items.extend(item[:_MAX_EXPORTS])
        else:
            found.append(item)
    return [p if p.startswith(".") else f"./{p}" for p in found if isinstance(p, str) and p]


def _packages(base: Path, folders: list[str], own: list[IndexedFile]) -> Iterator[_Package]:
    """The packages committed directly under each of ``folders`` (``node_modules``). One past the
    limit has no files and is not complete."""
    written: set[str] = set()
    for f in own:
        written.update(_PACKAGE_WORD.findall(f.text))
    beside: dict[str, set[str]] = {}
    count = 0
    for folder in folders:
        declared = _declared(base, posixpath.dirname(folder), beside)
        installed = list(_package_names(base / folder))
        if declared and not any((base / folder).parent.joinpath(n).is_file() for n in _LOCKFILES):
            declared = [*declared, _depended_on(base / folder, installed, declared)]
        for name, where in installed:
            count += 1
            package = _Package(
                name, f"{folder}/{where}", any(name in names for names in declared))
            if count > _MAX_PACKAGES:
                package.complete = False
                yield package
                return
            package.named = name.rsplit("/", 1)[-1] in written
            _list_files(base, package)
            if package.files or not package.complete:
                yield package


def _package_names(folder: Path) -> Iterator[tuple[str, str]]:
    """``(name, path)`` of each package in a ``node_modules``. No package has a name with a dot in
    front: `.vite`, `.cache` and `.bin` are a tool's own, read only when something loads from
    them. pnpm keeps the packages in `.pnpm/<name>@<version>/node_modules/<name>`."""
    for name in _entries(folder):
        if name == _PNPM:
            for kept in islice(_entries(folder / name), _MAX_PACKAGES + 1):
                inside = f"{name}/{kept}" if kept == _FOLDER else f"{name}/{kept}/{_FOLDER}"
                for inner, path in _package_names(folder / inside):
                    yield inner, f"{inside}/{path}"
        elif name.startswith("."):
            continue
        elif name.startswith("@"):
            yield from ((f"{name}/{inner}",) * 2 for inner in _entries(folder / name))
        else:
            yield name, name


def _depended_on(
    folder: Path, installed: list[tuple[str, str]], declared: list[set[str]]
) -> set[str]:
    """What the declared packages need, and those in turn, by their own manifests. Without a
    lockfile that is all there is to tell what an install brought from what somebody put there."""
    places: dict[str, list[str]] = {}
    for name, path in installed[:_MAX_PACKAGES]:
        places.setdefault(name, []).append(path)
    known = {name for name in places if any(name in names for names in declared)}
    queue = deque(path for name in known for path in places[name])
    while queue:
        readings = _json(folder / queue.popleft() / "package.json")
        for value in (data.get(key) for data in readings for key in _NEEDS):
            for name in value if isinstance(value, dict) else ():
                if name in places and name not in known:
                    known.add(name)
                    queue.extend(places[name])
    return known


def _entries(folder: Path) -> list[str]:
    try:
        with os.scandir(folder) as listing:
            return sorted(e.name for e in listing if not is_link(Path(e.path)))
    except OSError:
        return []


def _list_files(base: Path, package: _Package) -> None:
    root = base / package.folder
    if root.suffix.lower() in JS_SUFFIXES and is_regular_file(root):
        found: Iterable[Path] = [root]  # `node_modules/helper.js`, which Node loads by name too
    elif path_is_dir(root):
        found = walk_files(root)
    else:
        return
    for k, path in enumerate(found):
        if k >= _MAX_PACKAGE_FILES:
            package.complete = False
            return
        if path.suffix.lower() not in JS_SUFFIXES or path.name.lower().endswith(_DECLARATIONS):
            continue
        try:
            package.files.append((path.relative_to(base).as_posix(), path.stat().st_size))
        except OSError:
            package.complete = False


def _declared(base: Path, folder: str, beside: dict[str, set[str]]) -> list[set[str]]:
    """The package names the manifests and lockfiles beside ``node_modules`` (and above it in the
    component) declare, one set for each folder. The one inside ``node_modules`` itself vouches
    for nothing. ``beside`` keeps what each folder declares."""
    out = []
    while True:
        if folder not in beside:
            beside[folder] = _declared_in(base / folder if folder else base)
        if beside[folder]:
            out.append(beside[folder])
        if not folder:
            return out
        folder = posixpath.dirname(folder)


def _declared_in(here: Path) -> set[str]:
    names: set[str] = set()
    readings = _json(here / "package.json")
    for value in (data.get(key) for data in readings for key in _DEPENDENCY_KEYS):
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
    return names


def bundled_code(
    index: FileIndex, *, every_package: bool, run: Collection[str] = (),
    loaded: Collection[str] = (),
) -> BundledCode:
    """The files to read for malicious indicators only (see the module docstring), when nothing
    outside ``node_modules`` is to be followed further: ``PackageReader`` in one step."""
    reader = PackageReader(index)
    reader.start(index, run, loaded)
    return reader.finish(every_package=every_package)


def _read_packages(reader: PackageReader, packages: list[_Package]) -> None:
    packages.sort(key=lambda p: (not p.named, p.declared, p.size, p.folder))
    reader.out.packages = len(packages)
    left = {p.folder for p in packages if not p.complete}
    # The code of every package first, then the tests and examples packages ship: a loader can be
    # filed there, and an honest one's should not push another package past the bounds.
    for tests in (False, True):
        for package in packages:
            # The entry files first: a large package is read as far as the bounds go.
            for relpath, size in sorted(
                    package.files, key=lambda f: (f[0].count("/"), "index." not in f[0], f)):
                if relpath in reader.known or _is_fixture(relpath[len(package.folder):]) != tests:
                    continue
                if reader.full(size) or size > MAX_FILE_BYTES:
                    left.add(package.folder)
                elif reader.take(relpath, loaded=False) is None:
                    left.add(package.folder)
    unread = set(reader.out.unread)
    left |= {p.folder for p in packages if any(path in unread for path, _ in p.files)}
    reader.out.packages_read = len(packages) - len(left)
    reader.out.undeclared_unread = [
        p.folder for p in packages if p.folder in left and not p.declared]
