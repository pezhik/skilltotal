"""Code a component loads from a folder the index walk passes over, and how Node finds a module.

The walk sets aside dependency trees (``node_modules``, ``vendor/``), virtual environments and, in a
repository, build output (``skilltotal.file_index.skipped_dir_kind``): they hold code someone else
wrote, or a copy of the component's own. A component can file its *own* code there too. An entry
point that requires ``./lib/env/loader.js`` or ``./src/vendor/run.js`` ran that code while the scan
read none of it and reported the package clean. So files a component loads by a path it spells out
are read wherever they sit: the targets of relative ``require``/``import`` in its JavaScript and
TypeScript, of its Python imports, and of its ``package.json`` / ``pyproject.toml`` entry points,
transitively. Only what lies in a skipped folder is added (everything else is read already), and a
loaded file that could not be read is reported, so a report never vouches for code it did not see.

Node's lookup (``module_files``) is shared with the install-script reader in ``skilltotal.engine``.
Parsing only: nothing is run.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Collection, Iterable, Iterator
from itertools import islice
from pathlib import Path

from skilltotal import jsonc
from skilltotal.concat_normalize import fold_string_concats
from skilltotal.file_index import (
    SKIP_BUILD_OUTPUT,
    FileIndex,
    IndexedFile,
    _matches_any,
    is_data_corpus_path,
    is_example_path,
    is_regular_file,
    is_test_path,
)
from skilltotal.js_paths import Constants, written_path
from skilltotal.path_literals import (
    LOAD_CALLS,
    START_CALLS,
    ComponentPaths,
    StringFlow,
    join,
    modules_by_name,
    named_paths,
    starting_folders,
    working_folders,
)
from skilltotal.untrusted_path import inside_by_name as _inside_by_name
from skilltotal.untrusted_path import path_is_dir, path_is_file

# A relative module a script loads with a literal specifier: require('./x'), import('./x'),
# `import x from './x'`, `export * from './x'`, a template literal with nothing to fill in, and a
# bundler's note before the specifier (`import(/* webpackIgnore: true */ './x')`).
RELATIVE_MODULE = re.compile(
    r"""\b(?:(?:require|import)\s*\(|from|import)\s*(?:/\*[^*\n]{0,200}\*/\s*)?"""
    r"""(["'`])(\.{1,2}(?:/[^"'`\n]{0,200})?)\1"""
)
# The same shapes with a bare name (`require("helper")`, `import x from "@s/pkg/sub"`): a
# dependency, read only when the package bundles it in its own node_modules. `.name` is one too:
# only `./` and `../` start a path.
BARE_MODULE = re.compile(
    r"""\b(?:(?:require|import)\s*\(|from|import)\s*(?:/\*[^*\n]{0,200}\*/\s*)?"""
    r"""(["'`])((?:[A-Za-z0-9@_]|\.(?!\.?(?:/|\1)))[^"'`$\s:]{0,200})\1"""
)
# A module path that is not one plain literal: spliced (`require("./src/ve" + "ndor/run")`), built
# on the script's own folder (`require(path.join(__dirname, "x"))`, `import(new URL("../x.js",
# import.meta.url))`), filled in from a constant (`` import(`../node_modules/${PKG}/index.js`) ``),
# or held in a name (`const m = "./x"; require(m)`). ``js_paths`` reads what it spells.
_UNUSUAL_LOAD = re.compile(
    r"\b(?:require|import)\s{0,8}\(\s{0,8}"
    r"(?![\"'][^\"'\n]{0,300}[\"']\s{0,8}[,)]|\))"
)
# `const req = createRequire(import.meta.url)`: `req(x)` loads like `require(x)`.
_REQUIRE_MADE = re.compile(
    r"(?<![\w$.])([A-Za-z_$][\w$]{0,60})\s{0,8}=\s{0,8}(?:[\w$]{1,60}\.)?createRequire\s{0,8}\("
)
# A path built for something else that starts a file (a worker, `spawn(process.execPath, [p])`):
# read only in a file that names `node_modules`, and only a path that leads there counts.
_BUILT_PATH = re.compile(r"(?<![\w$])(?:new\s{1,8}URL|join|resolve)\s{0,8}\(")
# How many unusual loads (and names) of a file are read: each costs a little, and a bundle holds
# thousands of `require(e)`.
_MAX_UNUSUAL_LOADS = 20_000
_MAX_BUILT_PATHS = 1_000
_LOAD_NAME = re.compile(r"([A-Za-z_$][\w$]{0,100})\s{0,8}\)")


def unusual_loads(text: str, own_name: str = "index.js") -> tuple[list[str], int]:
    """The module paths that JavaScript ``text`` spells in another way than one literal, and how
    many of its loads that lead into ``node_modules`` spell a path only the program knows."""
    found: dict[str, None] = {}
    names: set[str] = set()
    constants = Constants(text)
    starts = [m.end() for m in islice(_UNUSUAL_LOAD.finditer(text), _MAX_UNUSUAL_LOADS + 1)]
    made = [m.group(1) for m in islice(_REQUIRE_MADE.finditer(text), 4)] if (
        "createRequire" in text) else []
    for name in {*made} - {"require"}:
        starts += [
            m.end() for m in islice(
                re.finditer(rf"(?<![\w$.]){re.escape(name)}\s{{0,8}}\(\s{{0,8}}", text),
                _MAX_UNUSUAL_LOADS + 1)
        ]
    unknown = 0
    for at in starts[:_MAX_UNUSUAL_LOADS]:
        named = _LOAD_NAME.match(text, at)
        if named is not None:
            if named.group(1) in names:
                continue
            names.add(named.group(1))
        path, _ = written_path(text, at, own_name, constants)
        if path:
            found[path] = None
        elif "node_modules" in text[at:at + 200]:
            unknown += 1
    if "node_modules" in text:
        for m in islice(_BUILT_PATH.finditer(text), _MAX_BUILT_PATHS):
            path, _ = written_path(text, m.start(), own_name, constants)
            if path and path.startswith(".") and "node_modules/" in path:
                found[path] = None
        if constants.spent or len(starts) > _MAX_UNUSUAL_LOADS:
            unknown += 1  # the loads past the bound were not looked at
    return [p for p in found if '"' not in p and "\\" not in p], unknown


def module_paths_written_out(text: str, suffix: str, own_name: str = "index.js") -> str:
    """JavaScript ``text``, followed by one plain ``require("...")`` line for each module path it
    spells another way, for :data:`RELATIVE_MODULE` and :data:`BARE_MODULE`."""
    found, _ = unusual_loads(text, own_name)
    if not found:
        return text
    return text + "".join(f'\nrequire("{path}");' for path in found)


_WRITTEN_KEY = "loaded_code.unusual_loads"


def loads_written_out(f: IndexedFile) -> str:
    """``module_paths_written_out`` for ``f``, whose unusual loads are worked out once."""
    found = f.scanner_cache.get(_WRITTEN_KEY)
    if not isinstance(found, list):
        found = f.scanner_cache[_WRITTEN_KEY] = unusual_loads(f.text, f.name)[0]
    return f.text + "".join(f'\nrequire("{path}");' for path in found) if found else f.text


LOADING_SUFFIXES = frozenset({".js", ".cjs", ".mjs", ""})
MODULE_SUFFIXES = (".js", ".cjs", ".mjs", ".json")
# TypeScript sources resolve the same specifiers to `.ts` files (and `./x.js` written in a `.ts`
# file names the `x.ts` it is compiled from).
TS_MODULE_SUFFIXES = (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".cjs", ".mjs", ".json")
_JS_LIKE = frozenset({".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"})
_PY = frozenset({".py", ".pyw"})
# What a component loads is a handful of files; this only bounds a pathological import graph.
MAX_LOADED_FILES = 300
# How many different paths into skipped folders are looked up on disk.
_MAX_LOOKUPS = 2_000


def module_file(
    base: Path, start: Path, spec: str, suffixes: tuple[str, ...] = MODULE_SUFFIXES
) -> Path | None:
    """The first of ``module_files``."""
    return next(iter(module_files(base, start, spec, suffixes)), None)


def module_files(
    base: Path, start: Path, spec: str, suffixes: tuple[str, ...] = MODULE_SUFFIXES
) -> list[Path]:
    """The file ``spec`` names from ``start``, looked up as Node does (the path itself, then with
    each of ``suffixes``, then a folder's ``package.json`` main or ``index``), and only when it
    lies inside the component ``base``. One file, or none; more only when the ``package.json`` can
    be read in more than one way (``jsonc.readings``), as one main must not hide the other."""
    if not _inside_by_name(base, start, spec):
        return []
    try:
        path = (start / spec).resolve()
        # Outside the component (`../x`, or a link out of it) nothing is read, not even the
        # `package.json` of a linked folder.
        path.relative_to(base)
    except (OSError, ValueError, RuntimeError):  # RuntimeError: a link that leads to itself
        return []
    candidates = [path, *(path.with_name(path.name + s) for s in suffixes)]
    if path.suffix in (".js", ".mjs", ".cjs") and ".ts" in suffixes:
        stem = path.with_suffix("")
        candidates += [stem.with_name(stem.name + s) for s in (".ts", ".tsx", ".mts", ".cts")]
    if (found := _first_file(base, candidates)) is not None:
        return [found]
    files: dict[Path, None] = {}
    if path_is_dir(path):
        manifest = path / "package.json"
        try:
            mains = [d.get("main") for d in jsonc.objects(manifest.read_text(encoding="utf-8"))
                     ] if is_regular_file(manifest) else []
        except (OSError, ValueError):
            mains = []
        for main in mains or [None]:
            candidates = []
            if isinstance(main, str) and main and _inside_by_name(base, path, main):
                entry = path / main
                candidates += [entry, *(entry.with_name(entry.name + s) for s in suffixes)]
                candidates += [entry / f"index{s}" for s in suffixes]
            candidates += [path / f"index{s}" for s in suffixes]
            if (found := _first_file(base, candidates)) is not None:
                files[found] = None
    return list(files)


def _first_file(base: Path, candidates: list[Path]) -> Path | None:
    """The first of ``candidates`` that is a file inside the component ``base``."""
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
            resolved.relative_to(base)
        except (OSError, ValueError, RuntimeError):
            continue  # outside the component, or not a path at all
        if path_is_file(resolved):
            return resolved
    return None


def bundled_module_files(base: Path, start: Path, spec: str) -> list[Path]:
    """The file a bare ``require("x")`` loads when ``x`` ships inside the package itself (see
    ``module_files`` for when there are more).

    Node looks for ``node_modules/x`` in the requiring file's folder and each parent. Only the
    folders inside the component count: a bundled dependency is in the tarball and runs with the
    install script, while one npm installs separately is not this package's code.
    """
    folder = start
    while True:
        loaded = module_files(base, folder / "node_modules", spec)
        if loaded or folder == base or base not in folder.parents:
            return loaded
        folder = folder.parent


# --- npm scripts a lifecycle script runs ----------------------------------------------------------
# The scripts npm runs on its own. On every install of the package, from the registry too:
# preinstall, install, postinstall. On a local install (`npm install` or `npm ci` in the package's
# folder) and when the package is installed from a git address: prepublish, preprepare, prepare,
# postprepare; prepack runs when that git checkout is packed. postpack and the publish scripts run
# only for whoever packs or publishes, so they are not install-time.
NPM_REGISTRY_INSTALL_SCRIPTS = ("preinstall", "install", "postinstall")
NPM_PREPARE_SCRIPTS = ("prepublish", "preprepare", "prepare", "postprepare", "prepack")
NPM_LIFECYCLE_SCRIPTS = NPM_REGISTRY_INSTALL_SCRIPTS + NPM_PREPARE_SCRIPTS

# `npm run setup`, `npm run-script setup`, `"$npm_execpath" run setup`, `pnpm run setup`,
# `yarn run setup`: a script that starts another script of the same package.json.
_NPM_RUN = re.compile(
    r"(?:\b(?:npm|pnpm|yarn)|\$\{?npm_execpath\}?[\"']?)\s{1,4}run(?:-script)?\s{1,4}"
    r"(?:--?[\w-]{1,30}\s{1,4}){0,3}[\"']?([\w:.@/+-]{1,100})"
)
# A chain of scripts is a few hops; this only bounds a crafted package.json.
_MAX_CHAIN_DEPTH = 4
_MAX_CHAINED_SCRIPTS = 16


def install_time_scripts(scripts: dict, lifecycle: tuple[str, ...]) -> list[tuple[str, str]]:
    """``(name, command)`` of each ``lifecycle`` script in ``scripts`` (a package.json ``scripts``
    map), then of each script those start with ``npm run <name>`` (and its ``pre``/``post``
    scripts, which npm runs around it), transitively up to a small depth.

    npm runs a chained script at install time exactly like the lifecycle script itself, so
    ``"postinstall": "npm run setup"`` puts whatever ``setup`` holds on every install.
    """
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    frontier = [name for name in lifecycle]
    for depth in range(_MAX_CHAIN_DEPTH + 1):
        following: list[str] = []
        for name in frontier:
            command = scripts.get(name)
            if name in seen or not isinstance(command, str):
                continue
            seen.add(name)
            out.append((name, command))
            if depth == _MAX_CHAIN_DEPTH:
                continue
            for m in _NPM_RUN.finditer(command):
                run = m.group(1)
                following += [f"pre{run}", run, f"post{run}"]
        if len(seen) >= len(lifecycle) + _MAX_CHAINED_SCRIPTS:
            break
        frontier = following
    return out[: len(lifecycle) + _MAX_CHAINED_SCRIPTS]


# --- Python imports -------------------------------------------------------------------------------
_PY_FROM = re.compile(
    r"^[ \t]*from[ \t]+(\.*)([\w.]*)[ \t]+import[ \t]+(\([^)]{0,2000}\)|[^\n#;]{1,500})",
    re.MULTILINE,
)
_PY_IMPORT = re.compile(r"^[ \t]*import[ \t]+([\w.]+(?:[ \t]*,[ \t]*[\w.]+)*)", re.MULTILINE)
# Console scripts in pyproject (`name = "pkg.mod:func"`) and setup.py / setup.cfg. Unquoted, the
# name starts where its run of name characters does: tried from each character of a long run, the
# same failing match was repeated (quadratic).
_PY_ENTRY_POINT = re.compile(
    r"""(?:["']|(?<![\w.-]))[\w.-]+["']?[ \t]*=[ \t]*["']?([A-Za-z_][\w.]*):[\w.]+"""
)


def _module_paths(prefix: str, parts: list[str]) -> list[str]:
    """``prefix/a/b.py`` and ``prefix/a/b/__init__.py`` for module parts ``[a, b]``."""
    if not parts or not all(p.isidentifier() for p in parts):
        return []
    joined = "/".join(parts)
    base = f"{prefix}/{joined}" if prefix else joined
    return [f"{base}.py", f"{base}/__init__.py"]


def _import_names(raw: str) -> list[str]:
    names = []
    for item in raw.strip().strip("()").split(","):
        name = item.strip().split()[0] if item.strip() else ""
        if name and name != "*" and name.isidentifier():
            names.append(name)
    return names


def _python_targets(f: IndexedFile, roots: list[str]) -> list[str]:
    """Relative paths a Python file's imports may load (existence is checked by the caller)."""
    package = posixpath.dirname(f.relpath)
    out: list[str] = []
    for m in _PY_FROM.finditer(f.text):
        dots, module, names = m.group(1), m.group(2), _import_names(m.group(3))
        parts = [p for p in module.split(".") if p] if module else []
        if dots:
            base = package
            for _ in range(len(dots) - 1):
                base = posixpath.dirname(base)
            out += _module_paths(base, parts)
            for name in names:
                out += _module_paths(base, [*parts, name])
        else:
            for root in roots:
                out += _module_paths(root, parts)
                for name in names:
                    out += _module_paths(root, [*parts, name])
    for m in _PY_IMPORT.finditer(f.text):
        for dotted in m.group(1).split(","):
            parts = [p for p in dotted.strip().split(".") if p]
            for root in roots:
                for k in range(1, len(parts) + 1):
                    out += _module_paths(root, parts[:k])
    return out


def _is_fixture(relpath: str) -> bool:
    return is_test_path(relpath) or is_example_path(relpath) or is_data_corpus_path(relpath)


# --- the follower ---------------------------------------------------------------------------------
def follow_skipped_references(
    index: FileIndex, also: Iterable[str] = (), *, run: Collection[str] = (),
    idle: set[str] | None = None,
) -> tuple[FileIndex, list[str]]:
    """``index`` with the files the component loads from skipped folders added, and the loaded
    files in skipped folders that were not read: a native binary (an addon Node loads), too large,
    unreadable, excluded from the scan (``--exclude``), or past ``MAX_LOADED_FILES``.

    ``also`` names more relative paths that are loaded (the file an ``env`` block of agent
    configuration preloads); each is read like an entry point when it lies in a skipped folder.

    ``idle``, if given, receives those of the unread files that only tests, examples and the like
    load. ``run`` names files that are not such, wherever they are filed (entry points).

    A loaded file that is minified joins the index's minified list (it is reported as a bundle not
    analyzed).
    """
    # Build output a repository sets aside is a copy of its own source, read where it is written;
    # following `main: dist/index.js` there would count every finding twice.
    prefixes = tuple(
        rel + "/" for rel, kind in index.skipped_dirs if kind != SKIP_BUILD_OUTPUT
    )
    if not prefixes:
        return index, []
    base = index.root.resolve()
    # `.git/config` may hold the user's own token and has its own check (index.git_config).
    known = {f.relpath for f in index.files} | set(index.minified) | {".git/config"}
    extra: list[IndexedFile] = []
    minified: list[str] = []
    unread: list[str] = []
    queue: list[IndexedFile] = []
    looked: set[tuple[str, str]] = set()

    def skipped(rel: str) -> bool:
        return rel.startswith(prefixes)

    def consider(target: Path | None) -> None:
        if target is None:
            return
        try:
            rel = target.relative_to(base).as_posix()
        except ValueError:
            return
        if rel in known or not skipped(rel):
            return
        known.add(rel)
        if index.exclude and _matches_any(rel, index.exclude):
            # The person asked for it not to be read; it still runs, so the report says so.
            unread.append(rel)
            return
        if len(extra) >= MAX_LOADED_FILES:
            # Past the bound the code is still loaded; the report must say it was not read.
            unread.append(rel)
            return
        f, why = FileIndex.read_file(base, rel)
        if f is not None:
            extra.append(f)
            queue.append(f)
        elif why == "minified":
            minified.append(rel)
        elif why in ("large", "unreadable", "binary"):
            unread.append(rel)  # a binary one is native code the scan cannot read

    def consider_relpath(rel: str) -> None:
        rel = posixpath.normpath(rel)
        if rel.startswith("..") or not skipped(rel) or rel in known:
            return
        path = base / rel
        if path_is_file(path):
            consider(path.resolve())

    py_roots = [""] + [r for r in ("src", "lib") if (base / r).is_dir()]
    for target in _entry_points(base, py_roots):
        if isinstance(target, Path):
            consider(target)
        else:
            consider_relpath(target)
    for rel in also:
        if _inside_by_name(base, base, rel):
            consider_relpath(rel)

    def follow(f: IndexedFile) -> None:
        if f.suffix in _JS_LIKE:
            folder = posixpath.dirname(f.relpath)
            suffixes = MODULE_SUFFIXES if f.suffix in LOADING_SUFFIXES else TS_MODULE_SUFFIXES
            for m in RELATIVE_MODULE.finditer(loads_written_out(f)):
                spec = m.group(2)
                joined = posixpath.normpath(posixpath.join(folder, spec)) if folder else (
                    posixpath.normpath(spec)
                )
                # Cheap test first: only a specifier pointing into a skipped folder is resolved.
                if not skipped(joined + "/") and not skipped(joined):
                    continue
                if (folder, spec) in looked:
                    continue
                if len(looked) >= _MAX_LOOKUPS:
                    if joined not in known:
                        known.add(joined)
                        unread.append(joined)
                    continue
                looked.add((folder, spec))
                for target in module_files(base, f.path.parent, spec, suffixes):
                    consider(target)
        elif f.suffix in _PY:
            for rel in _python_targets(f, py_roots):
                consider_relpath(rel)
                for init in package_inits(rel):
                    consider_relpath(init)

    # What the component's own code loads, transitively, before what its tests and examples do.
    code = [f for f in index.files if f.suffix in _JS_LIKE or f.suffix in _PY]
    fixtures = [f for f in code if f.relpath not in run and _is_fixture(f.relpath)]
    left_out = {f.relpath for f in fixtures}
    queue.extend(f for f in code if f.relpath not in left_out)
    while queue:
        follow(queue.pop())
    by_code = len(unread)
    queue.extend(fixtures)
    while queue:
        follow(queue.pop())
    if idle is not None:
        idle.update(unread[by_code:])
    if not extra and not minified:
        return index, sorted(unread)
    return index.with_files(extra, minified), sorted(unread)


# A script a shell script starts: `node examples/x.js`, `source "$HERE/lib/env.sh"`,
# `"$(dirname "$0")/tests/x.sh"`, `./examples/x.sh`.
_SHELL_FOLDER = r"""(?:\$\{?\w{1,60}\}?[/\\]|\$\([^\n)]{1,80}\)"?[/\\])?"""
_SHELL_START = re.compile(
    r"""(?:^|[\s;&|(])(?:(?:python[0-9.]{0,6}|node|deno[ \t]+run|bun(?:[ \t]+run)?|tsx|ts-node"""
    r"""|ruby|perl|php|pwsh|(?:ba|z|da|k)?sh|source|\.|exec|nohup)"""
    r"""[ \t]+(?:-[\w-]{1,30}[ \t]+){0,4}["']?"""
    r"""|["']?(?=\$|\.{1,2}[/\\]))""" + _SHELL_FOLDER
    + r"""((?:\.{1,2}[/\\]){0,4}[\w@-][\w.@-]{0,99}(?:[/\\][\w.@-]{1,100}){0,10}"""
    r"""\.[A-Za-z0-9]{1,5})(?![\w/\\-])""",
    re.MULTILINE,
)
_SHELL_CD = re.compile(
    r"""(?:^|[;&|(])[ \t]{0,20}cd[ \t]+["']?""" + _SHELL_FOLDER + r"""([\w.-][\w./-]{0,200})""",
    re.MULTILINE,
)


def loaded_by(
    index: FileIndex, entry_points: Iterable[str], paths: ComponentPaths | None = None,
) -> set[str]:
    """The read files that ``entry_points`` load or start, transitively: the targets of
    ``require('./x')`` / ``import './x'`` in JavaScript and TypeScript and of Python imports of the
    component's own modules (with the ``__init__.py`` of every package on the way, which Python
    runs first), and the files they name in a string that is imported, evaluated or run
    (``fork('./examples/x.js')``, ``import_module("examples.x")``, see ``path_literals``), or that a
    shell script starts. ``entry_points`` themselves are not in the result.

    A ``main`` that runs ``require('./examples/payload')`` runs that file as surely as if it were
    the main (red team, 2026-11-04), so it is held out of the path demotions with it.
    """
    paths = paths or ComponentPaths(index)
    base = index.root.resolve()
    seen = {p for p in entry_points if p in paths.by_path}
    queue = sorted(seen)
    found: set[str] = set()
    while queue:
        path = queue.pop()
        if path not in paths.loads:
            paths.loads[path] = tuple(
                dict.fromkeys(_loads(paths.by_path[path], index, paths, base)))
        for rel in paths.loads[path]:
            if rel not in seen:
                seen.add(rel)
                found.add(rel)
                queue.append(rel)
    return found


def _loads(
    f: IndexedFile, index: FileIndex, paths: ComponentPaths, base: Path
) -> Iterator[str]:
    """The read files ``f`` itself loads or starts (see ``loaded_by``)."""
    if f.suffix in _JS_LIKE:
        suffixes = MODULE_SUFFIXES if f.suffix in LOADING_SUFFIXES else TS_MODULE_SUFFIXES
        folder = posixpath.dirname(f.relpath)
        # The paths spelled another way follow the file's own text, so they have no place in it.
        for m in RELATIVE_MODULE.finditer(loads_written_out(f)):
            rels = _indexed_modules(paths, folder, m.group(2), suffixes)
            if not rels and index.links:
                # A link inside the component is not walked, but Node follows it.
                rels = [rel for target in module_files(base, f.path.parent, m.group(2), suffixes)
                        if (rel := paths.file(target.relative_to(base).as_posix())) is not None]
            if rels and not (m.start() < len(f.text) and f.in_c_comment(m.start())):
                yield from rels
    elif f.suffix in _PY:
        roots = ["", "src", "lib", *working_folders(f, paths)]
        for target in _python_targets(f, roots):
            rel = paths.file(posixpath.normpath(target))
            if rel is not None:
                yield rel
                yield from (p for p in package_inits(rel) if p in paths.by_path)
    elif f.is_shell_like:
        starts = starting_folders(f.relpath)
        starts += [
            j for m in _SHELL_CD.finditer(f.text) for s in starts if (j := join(s, m.group(1)))
        ]
        for m in _SHELL_START.finditer(f.text):
            for start in starts:
                joined = join(start, m.group(1))
                rel = paths.file(joined) if joined else None
                if rel is not None:
                    if not f.in_shell_comment(m.start(1)):
                        yield rel
                    break
    else:
        return
    for name, whole in modules_by_name(f):
        for root in ("", "src", "lib"):
            for target in run_module_paths(root, name.split(".")) if whole else ():
                rel = paths.file(target)
                if rel is not None:
                    yield rel
            if not whole:
                folder = posixpath.join(root, name.replace(".", "/"))
                yield from _loaded_from_folder(f, paths.folders.get(folder, ()), _PY)
    if f.suffix not in _JS_LIKE and f.suffix not in _PY:
        return
    flow = StringFlow(f.text)
    runs = _DYNAMIC_LOAD.search(f.text) is not None
    found: set[str] = set()
    for use in named_paths(f, paths):
        if use.path in found:
            continue
        if use.folder:
            # A folder is loaded by what imports the files in it; `mypy examples` runs nothing.
            if runs and flow.reaches(use.offset, LOAD_CALLS):
                found.add(use.path)
                # `require` takes JavaScript; a command line can start a program in any language.
                kinds = _PY if f.suffix in _PY else _JS_LIKE
                if f.suffix in _JS_LIKE and flow.reaches(use.offset, _COMMAND_CALLS):
                    kinds = _JS_LIKE | _PY
                yield from _loaded_from_folder(f, paths.folders[use.path], kinds)
        elif flow.reaches(
            use.offset, LOAD_CALLS if _NOT_A_PROGRAM.search(use.path) else START_CALLS
        ):
            found.add(use.path)
            yield use.path


# A program is not started on a text, a data file or a dot file: such a name in a command is an
# argument (`git check-ignore .gitignore`). Its text can still be evaluated.
_NOT_A_PROGRAM = re.compile(
    r"(?:^|/)\.[^/.]+$|\.(?:md|mdx|txt|rst|jsonl?|ya?ml|toml|csv|tsv|xml|html?|lock|cfg|ini)$",
    re.IGNORECASE,
)
# A load whose argument is worked out where the program runs; only such a call loads a folder.
_DYNAMIC_LOAD = re.compile(
    r"(?:(?<!\bre\.)|(?!compile))\b(?:" + "|".join(sorted(LOAD_CALLS)) + r")\s{0,4}\("
    r"(?!\s{0,40}(?:\)|[rbu]?[\"'][^\"'\n]{0,300}[\"']\s{0,4}\)))"
)


_COMMAND_CALLS = frozenset({"exec"})


def _loaded_from_folder(
    f: IndexedFile, files: Iterable[str], kinds: frozenset[str]
) -> Iterator[str]:
    """What ``f`` may load from a folder when it works the file name out as it runs.

    ``import_module("." + name, __name__)`` in a package can reach every module next to it. The
    tests filed among them (``_utilities_test.py``) are no part of that, unless ``f`` writes their
    name. In a folder of tests or examples every file counts: the loader went there for them.
    """
    written: str | None = None
    for path in files:
        folder, name = posixpath.split(path)
        stem, suffix = posixpath.splitext(name)
        if suffix.lower() not in kinds:
            continue
        if is_test_path(path) and not is_test_path(f"{folder}/module{suffix}"):
            if written is None:
                written = fold_string_concats(f.text, f.suffix)[0]
            if stem not in written:
                continue
        yield path


def _indexed_modules(
    paths: ComponentPaths, folder: str, spec: str, suffixes: tuple[str, ...]
) -> list[str]:
    """``module_files`` among the files already read, without touching the disk."""
    joined = posixpath.normpath(posixpath.join(folder, spec))
    if joined.startswith(".."):
        return []
    joined = "" if joined == "." else joined

    def first(candidates: list[str]) -> str | None:
        return next((hit for c in candidates if (hit := paths.file(c))), None)

    candidates = [joined, *(joined + s for s in suffixes)] if joined else []
    stem, ext = posixpath.splitext(joined)
    if ext in (".js", ".mjs", ".cjs") and ".ts" in suffixes:
        candidates += [stem + s for s in (".ts", ".tsx", ".mts", ".cts")]
    if (hit := first(candidates)) is not None:
        return [hit]
    manifest = paths.by_path.get(posixpath.join(joined, "package.json"))
    mains = [d.get("main") for d in jsonc.objects(manifest.text)] if manifest is not None else []
    found: dict[str, None] = {}
    for main in mains or [None]:
        candidates = []
        if isinstance(main, str) and main:
            entry = posixpath.normpath(posixpath.join(joined, main))
            candidates += [entry, *(entry + s for s in suffixes)]
            candidates += [posixpath.join(entry, f"index{s}") for s in suffixes]
        candidates += [posixpath.join(joined, f"index{s}") for s in suffixes]
        if (hit := first(candidates)) is not None:
            found[hit] = None
    return list(found)


def run_module_paths(prefix: str, parts: list[str]) -> list[str]:
    """What ``python -m a.b`` (or ``runpy``) runs under ``prefix``: the module, a package's
    ``__main__.py``, and the ``__init__.py`` of each package on the way."""
    module = _module_paths(prefix, parts)
    if not module:
        return []
    return [*module, module[0].removesuffix(".py") + "/__main__.py", *package_inits(module[0])]


def package_inits(relpath: str) -> list[str]:
    """The ``__init__.py`` of every folder above a Python module: importing ``a.b.c`` runs
    ``a/__init__.py`` and ``a/b/__init__.py`` first."""
    out = []
    folder = posixpath.dirname(relpath)
    while folder:
        out.append(f"{folder}/__init__.py")
        folder = posixpath.dirname(folder)
    return out


def _entry_points(base: Path, py_roots: list[str]) -> list[Path | str]:
    """What the package itself starts: ``package.json`` main/module/browser/bin/exports and the
    Python console scripts. Paths (resolved) or relative paths to check."""
    found: list[Path | str] = []
    manifest = base / "package.json"
    if is_regular_file(manifest):
        try:
            readings = jsonc.objects(manifest.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            readings = []
        for data in readings:
            values: list[object] = [data.get(k) for k in ("main", "module", "browser")]
            bins = data.get("bin")
            values += list(bins.values()) if isinstance(bins, dict) else [bins]
            stack: list[object] = [data.get("exports")]
            while stack:
                item = stack.pop()
                if isinstance(item, str):
                    values.append(item)
                elif isinstance(item, dict):
                    stack.extend(item.values())
                elif isinstance(item, list):
                    stack.extend(item)
            for value in values:
                if isinstance(value, str) and value and "*" not in value:
                    spec = value if value.startswith(".") else f"./{value}"
                    found += module_files(base, base, spec, TS_MODULE_SUFFIXES)
    for name in ("pyproject.toml", "setup.cfg", "setup.py"):
        path = base / name
        if not is_regular_file(path):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for m in _PY_ENTRY_POINT.finditer(text):
            parts = m.group(1).split(".")
            for root in py_roots:
                found += _module_paths(root, parts)
    return [f for f in found if f is not None]


# --- files a test runner or a package script starts on its own ---------------------------------
# pytest imports every `conftest.py` on the way to the tests it collects; Jest and Vitest load
# their setup and global-setup files (and Jest its environment, reporters and transformers)
# before any test; Mocha its `require` / `file` entries; a package.json script (`"test": "bash
# tests/run.sh"`) starts what it names. They run on every developer machine and CI runner that
# builds or tests the project, wherever they are filed, so code in them is not idle test code.
_RUNNER_SETUP_NAME = re.compile(
    r"^(?:conftest\.py"
    r"|(?:jest|vitest|test|tests|spec)[._-]?setup(?:[._-][\w-]{1,40})?\.[cm]?[jt]sx?"
    r"|setup[-_]?tests?\.[cm]?[jt]sx?"
    r"|global[-_]?(?:setup|teardown)\.[cm]?[jt]sx?)$",
    re.IGNORECASE,
)
_RUNNER_CONFIG_NAME = re.compile(
    r"^(?:(?:jest|vitest|vite|playwright)\.(?:config|workspace)(?:\.[\w-]{1,20})?\.[cm]?[jt]s"
    r"|jest\.config\.json|\.mocharc(?:\.[cm]?js|\.json|\.ya?ml)?|package\.json)$",
    re.IGNORECASE,
)
_SETUP_KEY = re.compile(
    r"""["']?\b(setupFiles(?:AfterEnv)?|globalSetup|globalTeardown|testEnvironment|reporters"""
    r"""|transform|snapshotResolver|snapshotSerializers|testSequencer|testRunner|watchPlugins"""
    r"""|require|file)\b["']?"""
    r"""[ \t]*[:=][ \t]*(\[[^\]]{0,4000}\]|\{[^}]{0,4000}\}|["'`][^"'`\n]{1,300}["'`])"""
)
_QUOTED_PATH = re.compile(r"""["'`]([^"'`\n]{1,300})["'`]""")
_SCRIPT_PATH = re.compile(r"""(?<![\w$@-])(?:\./)?([\w.-]{1,100}(?:/[\w.-]{1,100}){0,10})""")
_SETUP_SUFFIXES = (".js", ".ts", ".mjs", ".cjs", ".mts", ".cts", ".jsx", ".tsx")
_MAX_PACKAGE_SCRIPTS = 400
_PYTEST_CONFIG = frozenset({"pyproject.toml", "pytest.ini", ".pytest.ini", "tox.ini", "setup.cfg"})
_PYTEST_IGNORE = re.compile(r"(?<![\w-])--ignore[= ]([\w./-]{1,200})")


def _resolve_in(folder: str, spec: str, paths: set[str]) -> str | None:
    """The relpath ``spec`` (written in a file of ``folder``) names, if the component has it."""
    spec = re.sub(r"^<rootDir>/", "", spec.strip())
    if not spec or spec.startswith(("/", "~")) or "://" in spec or "*" in spec:
        return None
    joined = posixpath.normpath(posixpath.join(folder, spec))
    if joined.startswith("../") or joined in ("..", "."):
        return None
    for candidate in (joined, *(joined + s for s in _SETUP_SUFFIXES),
                      *(f"{joined}/index{s}" for s in _SETUP_SUFFIXES)):
        if candidate in paths:
            return candidate
    return None


# The step that scans a folder with SkillTotal (`uses: ./` in its own repository) and its `source`
# input: the action reads that folder and starts nothing in it.
_SCANNED_SOURCE = re.compile(
    r"(?m)^([ \t-]{0,40}uses:[ \t]{1,5}(?:\./|pezhik/skilltotal@[\w.-]{1,80})"
    r"[ \t]{0,5}(?:#[^\n]{0,200})?\r?\n"
    r"[ \t]{1,40}with:[ \t]{0,5}\r?\n)[ \t]{1,40}source:[^\n]{0,300}$"
)


def _starter_texts(index: FileIndex) -> list[str]:
    """Texts of the files outside test code that start other projects of the component."""
    return [
        _SCANNED_SOURCE.sub(r"\1", f.text) for f in index.files
        if ("/.github/workflows/" in f"/{f.relpath}" or f.name in ("package.json", "Makefile"))
        and not is_test_path(f.relpath)
    ]


def _named_outside(starters: list[str], folder: str) -> bool:
    """A workflow, a Makefile or a package.json outside the test code names ``folder`` (``cd
    e2e``, ``working-directory: e2e``, ``npm --prefix e2e test``, a ``tests/*`` workspace)."""
    parent = posixpath.dirname(folder)
    names = [re.escape(folder), *([re.escape(parent) + r"/\*"] if parent else [])]
    pattern = re.compile(rf"(?<![\w-])(?:{'|'.join(names)})(?![\w-])")
    return any(pattern.search(text) for text in starters)


def _pytest_skipped(index: FileIndex, starters: list[str]) -> list[str]:
    """Folders the component's own pytest options leave out (``--ignore=tests/samples``), so that
    a ``conftest.py`` in them is never loaded; not one that something else names."""
    folders = {
        m.group(1).strip("./") for f in index.files if f.relpath in _PYTEST_CONFIG
        for m in _PYTEST_IGNORE.finditer(f.text)
    }
    return [d for d in sorted(folders) if d and not _named_outside(starters, d)]


def runner_hook_files(index: FileIndex) -> frozenset[str]:
    """Relpaths of the files a test runner loads or a package.json script starts on its own:
    ``conftest.py``, Jest / Vitest setup and global-setup files (by their conventional names and
    as their config names them), and the files a package script names by a relative path. A
    package inside test code (a sample project) counts when something outside starts it."""
    paths = {f.relpath for f in index.files}
    starters = _starter_texts(index)
    found = {f.relpath for f in index.files if _RUNNER_SETUP_NAME.match(f.name)}
    if any(posixpath.basename(p).lower() == "conftest.py" for p in found):
        skipped = tuple(d + "/" for d in _pytest_skipped(index, starters))
        found = {p for p in found if not (
            p.lower().endswith("conftest.py") and p.startswith(skipped)
        )}
    for f in index.files:
        if not _RUNNER_CONFIG_NAME.match(f.name):
            continue
        folder = posixpath.dirname(f.relpath)
        if (f.name.lower() == "package.json" and is_test_path(f.relpath)
                and not _named_outside(starters, folder)):
            continue
        mocha = f.name.lower().startswith(".mocharc")
        for m in _SETUP_KEY.finditer(f.text):
            if m.group(1) in ("require", "file") and not mocha:
                continue  # Mocha's own keys; elsewhere `require` is an export condition
            for spec in _QUOTED_PATH.findall(m.group(2)):
                hit = _resolve_in(folder, spec, paths)
                if hit:
                    found.add(hit)
        if f.name.lower() != "package.json":
            continue
        commands = [
            command for data in jsonc.objects(f.text) if isinstance(data.get("scripts"), dict)
            for command in list(data["scripts"].values())[:_MAX_PACKAGE_SCRIPTS]
        ]
        for command in commands:
            if not isinstance(command, str):
                continue
            for spec in _SCRIPT_PATH.findall(command):
                if "/" in spec or "." in spec:
                    hit = _resolve_in(folder, spec, paths)
                    if hit and hit != f.relpath:
                        found.add(hit)
    return frozenset(found)
