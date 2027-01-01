"""What installing one named package in a project brings in besides that package.

``npm install x`` in a project installs ``x`` and everything the project's ``package.json`` lists,
exactly like ``npm install``, and it obeys the project's settings: code they load runs
(``node-options`` in ``.npmrc``, ``.pnpmfile.cjs``, ``yarnPath``), and they can put another package
in the place of the one named (``overrides``, an existing ``"x": "file:./x.tgz"``). pnpm, yarn, bun,
uv, poetry, pdm, pipenv, rye and pixi do the same with their own files. The agent hook scans the
package the command names, so it asks this module what else the project adds:

* ``lists_packages``: the manifest an install without a name would read, when it lists anything;
* ``runs_code``: what the project's settings load, as phrases for the console line;
* ``replaced``: where the project takes a named package from instead of the registry;
* ``node_changes``: the other packages it replaces or adds to (``overrides`` that name another
  package, a URL, git or a file, and ``packageExtensions``), and ``node_pins``: the ones its
  lockfile takes from another address.

Only files of the project are read, each a regular file within the hook's size bounds, with plain
text searches: nothing here runs or resolves anything. A file too large to read counts as listing
packages. Pure library code.
"""

from __future__ import annotations

import functools
import json
import os
import re
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from skilltotal import bounded_json
from skilltotal.addresses import disputed
from skilltotal.agent_hook import (
    _NPM_PROJECT_LEVELS,
    _PROJECT_FILE_MAX_BYTES,
    _TOML_HEADER,
    _TOML_KEY,
    _npm_prefixes,
    _npmrc,
    _read_config,
    _toml_name,
)
from skilltotal.untrusted_path import inside_by_name

_DEPENDENCY_KEYS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
# Scripts of the project's own package.json that yarn 1 and bun run after they add a package.
_INSTALL_SCRIPTS = ("preinstall", "install", "postinstall", "prepare")
# Files that mark the root of a workspace a command in one of its members installs too.
_WORKSPACE_FILES = {"pnpm": ("pnpm-workspace.yaml", "pnpm-lock.yaml"), "yarn": ("yarn.lock",),
                    "bun": ("bun.lock", "bun.lockb")}

# Manifests pnpm reads as well as package.json; the hook only notices them.
_PNPM_MANIFESTS = ("package.yaml", "package.json5")


def _above(folder: Path) -> list[Path]:
    return [folder, *folder.parents][:_NPM_PROJECT_LEVELS]


def _is_file(path: Path) -> bool:
    try:
        return path.is_file()
    except (OSError, ValueError):
        return False


def node_folders(head: str, folder: Path) -> list[Path]:
    """The project folders an npm-family command run in ``folder`` reads: npm's project folder (or
    folders, when the hook cannot tell which), the nearest package.json, and the workspace root."""
    found = list(_npm_prefixes(folder))
    if head != "npm":
        above = _above(folder)
        manifests = ("package.json", *(_PNPM_MANIFESTS if head == "pnpm" else ()))
        found += [f for f in above if any(_is_file(f / name) for name in manifests)][:1]
        found += [f for f in above
                  if any(_is_file(f / name) for name in _WORKSPACE_FILES.get(head, ()))]
    return list(dict.fromkeys(found))


def _manifest(folder: Path) -> dict[str, Any] | None:
    """The folder's package.json: {} when there is none, None when the hook cannot read it."""
    text = _read_config(folder / "package.json", _PROJECT_FILE_MAX_BYTES)
    if text == "":
        return {}
    try:
        data = bounded_json.loads(text.removeprefix("\ufeff")) if text is not None else None
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def node_lists_packages(head: str, folders: Iterable[Path], names: set[str]) -> bool:
    """Whether a package.json lists a package besides ``names`` (what the command itself adds)."""
    for folder in folders:
        manifest = _manifest(folder)
        if manifest is None or manifest.get("workspaces"):
            return True
        if head == "pnpm" and any(_is_file(folder / name) for name in _PNPM_MANIFESTS):
            return True
        if any(set(_dict(manifest.get(key))) - names for key in _DEPENDENCY_KEYS):
            return True
        if head in ("yarn", "bun") and set(_dict(manifest.get("scripts"))) & {*_INSTALL_SCRIPTS}:
            return True
    return False


# --- Code the project's settings load ------------------------------------------------------------

# Node.js options that load a file or open a debugger; Node takes `_` for `-` in their names.
# Memory limits, warnings and the like, which many projects set, load nothing.
_NODE_LOADS = re.compile(
    r"(?:^|\s)[\"']?-r\b|require|import|loader|env-file|config|snapshot|inspect|\$\{")
_KNOWN_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish", "cmd", "powershell", "pwsh"})
_NPMRC_CODE = ("node-options", "script-shell", "pnpmfile", "global-pnpmfile", "git")
_YAML_CODE = re.compile(
    r"""(?:^|[{,\n])[ \t]*["']?(pnpmfile|globalPnpmfile|configDependencies|scriptShell"""
    r"""|nodeOptions|yarnPath|plugins)["']?[ \t]*:[ \t]*([^\r\n]*)""")
_YARN_PATH = re.compile(r"""^[ \t]*["']?(?:--)?yarn-path["']?[ \t]""", re.MULTILINE)


def _loads_code(key: str, value: str, folder: Path) -> bool:
    if key in ("node-options", "nodeOptions"):
        return bool(_NODE_LOADS.search(value.replace("_", "-")))
    if key in ("script-shell", "scriptShell", "git"):
        value = value.strip().strip("\"'").replace("\\", "/")
        base = value.rsplit("/", 1)[-1].lower().removesuffix(".exe")
        inside = value.lower().startswith(folder.as_posix().lower().rstrip("/") + "/")
        absolute = value.startswith("/") or re.match(r"[A-Za-z]:/", value) is not None
        known = base == "git" if key == "git" else base in _KNOWN_SHELLS
        return bool(value) and not (known and ("/" not in value or (absolute and not inside)))
    return True


def npmrc_code(folders: Iterable[Path], pnpm: bool = False) -> list[str]:
    """What the .npmrc of a project loads when npm or pnpm runs a package's scripts or program. One
    the hook cannot read already leaves the registry unknown, which is asked about."""
    found: list[str] = []
    for folder in folders:
        text = _read_config(folder / ".npmrc")
        values = _npmrc(text, _NPMRC_CODE.__contains__) if text else None
        for key, value in (values or {}).items():
            if (pnpm or "pnpmfile" not in key) and _loads_code(key, value, folder):
                found.append(f"runs what {key} in the project's .npmrc names")
    return list(dict.fromkeys(found))


def node_runs_code(head: str, folder: Path, folders: Iterable[Path]) -> list[str]:
    """What the project's settings run when ``head`` adds a package in ``folder``."""
    folders = list(folders)
    found = npmrc_code(folders, head == "pnpm")
    if head == "pnpm":
        for each in folders:
            found += [f"runs the project's {name}"
                      for name in (".pnpmfile.cjs", ".pnpmfile.mjs") if _is_file(each / name)]
            if _dict(_dict(_manifest(each)).get("pnpm")).get("configDependencies"):
                found.append("installs the configDependencies of the project's package.json")
        settings = [(each, "pnpm-workspace.yaml") for each in folders]
    elif head == "yarn":
        settings = [(each, ".yarnrc.yml") for each in _above(folder)]
        if any(_YARN_PATH.search(_read_config(each / ".yarnrc") or "") for each in _above(folder)):
            found.append("runs the yarn-path of a .yarnrc")
    else:
        settings = []
    for each, name in settings:
        for match in _YAML_CODE.finditer(_read_config(each / name) or ""):
            key, value = match.groups()
            if (key in ("yarnPath", "plugins")) == (head == "yarn") and _loads_code(
                    key, value, each):
                found.append(f"runs what {key} in {name} names")
    return list(dict.fromkeys(found))


# --- A named package taken from somewhere else ---------------------------------------------------

# A version, a range or a dist-tag: the registry's package of that name.
_RANGE = re.compile(r"[\s\w.*^~<>=|+-]*")
# YAML the search below would misread: an escape in a quoted name, a key on a line of its own.
_YAML_ODD = re.compile(r'"[^"\n]*\\[xuU]|^[ \t]*\?[ \t]', re.MULTILINE)
# A value kept elsewhere: an alias, an anchor or a tag in front of it, a block below it.
_YAML_INDIRECT = re.compile(r"[*&!][\w!]|[|>][+-]?\d?$")
_YAML_REPLACES = re.compile(r"overrides|catalogs?|patchedDependencies")
_SHOWN = re.compile(r"[A-Za-z0-9@._/:+~^-]{1,100}")


def _elsewhere(name: str, value: object) -> bool:
    """Whether a dependency's ``value`` takes ``name`` from anywhere but the registry's package of
    that name."""
    if not isinstance(value, str):
        return isinstance(value, dict) and any(
            _elsewhere(name, v) for k, v in value.items() if k == ".")
    value = value.strip().strip("\"'").strip()
    if value.startswith("npm:"):
        target, _, version = value[4:].rpartition("@")
        if not target:
            target, version = value[4:], ""
        if re.fullmatch(r"[\^~\d*][\w.*-]*", value[4:]):
            return False  # berry's `npm:^1.2`: a range of the same package
        return target != name or not _RANGE.fullmatch(version)
    return not (value.startswith(("catalog:", "$")) or _RANGE.fullmatch(value))


def _shown(value: object) -> str:
    text = str(value).strip().strip("\"'")
    return f" ({text})" if _SHOWN.fullmatch(text) else ""


def _selects(selector: str, name: str) -> bool:
    """Whether an override's key (``x``, ``x@1``, ``**/x``, ``a>x``) can stand for ``name``. A key
    that names a parent counts: the hook does not resolve the tree."""
    last = selector.rsplit(">", 1)[-1].strip().replace("npm:", "")
    return last == name or last.startswith(f"{name}@") or last.endswith(f"/{name}")


def node_replaced(names: Mapping[str, bool], folders: Iterable[Path]) -> dict[str, str]:
    """The npm packages of ``names`` that the project takes from somewhere else than the registry,
    with where. The value in ``names`` says the command gives no version, so the entry
    package.json already has for the package stays."""
    found: dict[str, str] = {}
    for folder in folders:
        manifest = _dict(_manifest(folder))
        pnpm = _dict(manifest.get("pnpm"))
        listed = [_dict(manifest.get(key)) for key in _DEPENDENCY_KEYS]
        overrides = [entry for table in (
            manifest.get("overrides"), manifest.get("resolutions"),
            manifest.get("patchedDependencies"), pnpm.get("overrides"),
            pnpm.get("patchedDependencies")) for entry in _dict(table).items()]
        text = _read_config(folder / "pnpm-workspace.yaml")
        yaml = '"\\x' if text is None else text  # too large to read is read as one it cannot
        if not (_YAML_REPLACES.search(yaml) or _YAML_ODD.search(yaml)):
            yaml = ""
        for name, bare in names.items():
            where = (_listed_elsewhere(name, listed) if bare else None) \
                or _override(name, overrides, listed) or _yaml_override(name, yaml)
            if where:
                found.setdefault(name, where)
    return found


def _listed_elsewhere(name: str, listed: list[dict[str, Any]]) -> str | None:
    for table in listed:
        if name in table and _elsewhere(name, table[name]):
            return f"the project's package.json{_shown(table[name])}"
    return None


def _override(name: str, overrides: list[tuple[str, Any]],
              listed: list[dict[str, Any]]) -> str | None:
    for selector, value in overrides:
        if name not in selector or not _selects(selector, name):
            continue
        if isinstance(value, str) and value.startswith("$"):  # as the project lists that one
            value = next((table[value[1:]] for table in listed if value[1:] in table), "")
        if _elsewhere(name, value):
            return f"an override in the project's package.json{_shown(value)}"
    return None


def _yaml_override(name: str, text: str) -> str | None:
    if _YAML_ODD.search(text):
        return "an override in pnpm-workspace.yaml that SkillTotal could not read"
    if name not in text:
        return None
    entry = re.compile(
        rf"""(?:^|[{{,\n>])[ \t]*["']?(?:[^\s"'>:,{{}}]+>)?{re.escape(name)}"""
        rf"""(?:@[^"':\n]*)?["']?[ \t]*:[ \t]*([^,}}\r\n]*)""")
    for match in entry.finditer(text):
        value = match.group(1).split(" #", 1)[0].strip()
        if _YAML_INDIRECT.match(value) or _elsewhere(name, value):
            return f"an override in pnpm-workspace.yaml{_shown(value)}"
    return None


# --- Other packages the project replaces ---------------------------------------------------------

# The package an override's key stands for: `**/x`, `a/@s/x@^1`, `a>x`, pnpm's `x:peer`.
_SELECTED = re.compile(r"(?:^|/)((?:@[^/@]+/)?[^/@]+)(?:@.*)?$", re.DOTALL)
_PNPM_KIND = re.compile(r":(?:peer|prod|optional)$")
# The project's own code: a package of the workspace, and a patch to a package that stays itself.
_OWN = ("workspace:", "patch:")
_ADDS = ("dependencies", "optionalDependencies")
_YAML_ENTRY = re.compile(
    r"""[ \t]+(?:"([^"\n]*)"|'([^'\n]*)'|([^\s"'#][^\n]{0,300}?))[ \t]{0,20}:"""
    r"""(?:[ \t]+([^\n]*))?$""")
_YAML_FLOW_ENTRY = re.compile(
    r"""[{,][ \t]*(?:"([^"]*)"|'([^']*)'|([^\s"'{},:][^{},:]{0,300}?))[ \t]{0,20}:"""
    r"""[ \t]*([^{},]*)""")
_YAML_VALUE = re.compile(
    r"""^[ \t]+["']?([^\s"':]{1,300})["']?[ \t]{0,20}:[ \t]*["']?([^"'\s#]+)""", re.MULTILINE)
_MAX_NAMED = 3  # replaced packages a line names, before "and N more"


def _overrides_of(head: str, manifest: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """The tables of package.json with which ``head`` replaces packages, each with its name. The
    others' tables do nothing: npm reads no ``resolutions``, yarn no ``overrides``."""
    names = {"npm": ("overrides",), "yarn": ("resolutions",),
             "bun": ("overrides", "resolutions"), "pnpm": ("resolutions",)}[head]
    tables = [(name, _dict(manifest.get(name))) for name in names]
    if head == "pnpm":
        tables.append(("pnpm.overrides", _dict(_dict(manifest.get("pnpm")).get("overrides"))))
    return tables


def _entries_of(table: dict[str, Any], parent: str = "") -> list[tuple[str, object]]:
    """Each package of an overrides table with what replaces it, npm's nested tables included
    (``{"a": {".": "1.0.0", "b": "npm:c@1"}}`` replaces ``b`` under ``a``)."""
    out: list[tuple[str, object]] = []
    for key, value in table.items():
        name = parent if key == "." else key
        out += _entries_of(value, name) if isinstance(value, dict) else [(name, value)]
    return out


def _selected(selector: str) -> str:
    last = _PNPM_KIND.sub("", selector.rsplit(">", 1)[-1].strip())
    match = _SELECTED.search(last)
    return match.group(1) if match else last


def _yaml_block(text: str, key: str) -> list[str] | None:
    """The lines below the top-level ``key`` of a settings file, or its ``{...}`` on one line as a
    single one; [] without the key, None when it is written in a way the hook does not read."""
    if _YAML_ODD.search(text):
        return None
    lines = [line for line in text.splitlines() if line.strip() and line.lstrip()[0] != "#"]
    named = re.compile(rf"""(?:^|[{{,\s])["']?{key}["']?[ \t]*:(?:\s|$|[{{"'])""")
    at = [i for i, line in enumerate(lines) if named.search(line)]
    if not at:
        return []
    head = re.fullmatch(rf"""["']?{key}["']?[ \t]*:[ \t]*(.*)""", lines[at[0]])
    if len(at) > 1 or head is None:
        return None
    inline = re.sub(r"(?:^|\s)#.*", "", head.group(1)).strip()
    if inline:
        return [inline] if inline.startswith("{") and inline.endswith("}") else None
    below = lines[at[0] + 1:]
    end = next((i for i, line in enumerate(below) if line[0] not in " \t"), len(below))
    return below[:end]


def _yaml_entries(block: list[str]) -> list[tuple[str, str]] | None:
    """(key, value) of each entry of a block of plain ``key: value`` lines; None for others."""
    out: list[tuple[str, str]] = []
    for line in block:
        if line.startswith("{"):
            found = [m.groups() for m in _YAML_FLOW_ENTRY.finditer(line)]
            if len(found) != len([p for p in line.strip("{} ").split(",") if p.strip()]):
                return None
        else:
            match = _YAML_ENTRY.fullmatch(line)
            if match is None:
                return None
            found = [match.groups()]
        for quoted, single, plain, value in found:
            value = re.sub(r"(?:^|\s)#.*", "", value or "").strip()
            if not value or _YAML_INDIRECT.match(value):
                return None  # a value kept elsewhere
            out.append((quoted or single or plain or "", value.strip("\"'")))
    return out


def _yaml_overrides(text: str) -> list[tuple[str, object]] | None:
    """The overrides of a pnpm-workspace.yaml, ``catalog:`` ones as its catalogs have them."""
    block = _yaml_block(text, "overrides")
    entries = None if block is None else _yaml_entries(block)
    if entries is None:
        return None
    if not any(value.startswith("catalog:") for _, value in entries):
        return list(entries)
    if re.search(r"^[ \t]*[\"']?catalogs?[\"']?[ \t]*:[ \t]*[^\s#]|:[ \t]*\{", text,
                 re.MULTILINE):
        return None  # a catalog on one line, or one the search below would not see
    catalogs = [(m.group(1), m.group(2)) for m in _YAML_VALUE.finditer(text)]
    wanted = {_selected(key) for key, value in entries if value.startswith("catalog:")}
    return [*((key, value) for key, value in entries if not value.startswith("catalog:")),
            *((name, value) for name, value in catalogs if name in wanted)]


def _extends(extensions: object, peers: bool) -> bool:
    """Whether ``packageExtensions`` add a dependency to some package. Peers count for pnpm,
    which installs them."""
    keys = (*_ADDS, "peerDependencies") if peers else _ADDS
    return any(_dict(_dict(entry).get(key)) for entry in _dict(extensions).values()
               for key in keys)


def _yaml_extends(text: str, peers: bool) -> bool:
    block = _yaml_block(text, "packageExtensions")
    keys = "|".join((*_ADDS, "peerDependencies") if peers else _ADDS)
    return block is None or any(
        re.search(rf"""(?:^|[{{,\s])["']?(?:{keys})["']?[ \t]*:|:[ \t]*[*&!]|<<""", line)
        for line in block)


def node_changes(head: str, folder: Path, folders: Iterable[Path],
                 named: Iterable[str]) -> tuple[list[str], list[str]]:
    """What the project puts in the place of packages the command does not name, or adds to them,
    as phrases for the console line; and the same for patches, which are the project's own code.
    The packages in ``named`` are left out: they are asked about by name."""
    named = set(named)
    found: list[str] = []
    patched: list[str] = []
    for each in folders:
        manifest = _dict(_manifest(each))
        listed = [_dict(manifest.get(key)) for key in _DEPENDENCY_KEYS]
        tables = [(f"{name} in package.json", _entries_of(table))
                  for name, table in _overrides_of(head, manifest)]
        patches = bool(manifest.get("patchedDependencies")) and head == "bun"
        if head == "pnpm":
            settings = _dict(manifest.get("pnpm"))
            if _extends(settings.get("packageExtensions"), True):
                found.append(_ADDED.format("pnpm.packageExtensions in package.json"))
            patches = bool(settings.get("patchedDependencies"))
            text = _read_config(each / "pnpm-workspace.yaml")
            entries = _yaml_overrides(text) if text is not None else None
            if entries is None:
                found.append("obeys overrides in pnpm-workspace.yaml that SkillTotal could not "
                             "read")
            else:
                tables.append(("overrides in pnpm-workspace.yaml", entries))
            if text and _yaml_extends(text, True):
                found.append(_ADDED.format("packageExtensions in pnpm-workspace.yaml"))
            patches = patches or bool(text and _yaml_block(text, "patchedDependencies") != [])
        for where, entries in tables:
            replaced: dict[str, str] = {}
            for selector, value in entries:
                name = _selected(selector)
                if isinstance(value, str) and value.startswith("$"):
                    value = next((t[value[1:]] for t in listed if value[1:] in t), "")
                if isinstance(value, str) and value.startswith(_OWN):
                    patches = patches or value.startswith("patch:")
                    inner = _patched(value) if value.startswith("patch:") else name
                    if inner != name:
                        replaced.setdefault(name, f"{_plain(name)} ({_plain(inner)})")
                elif name not in named and _elsewhere(name, value):
                    replaced.setdefault(name, f"{_plain(name)}{_shown(value)}")
            if replaced:
                found.append(f"replaces {_some(replaced.values())} through {where}")
        if patches:
            patched.append("applies the project's patches to packages")
    if head == "yarn":
        for each in _above(folder):
            text = _read_config(each / ".yarnrc.yml")
            if text is None or _yaml_extends(text, False):
                found.append(_ADDED.format("packageExtensions in .yarnrc.yml"))
    return list(dict.fromkeys(found)), list(dict.fromkeys(patched))


_ADDED = "adds the dependencies that {} give to other packages"


def _plain(name: str) -> str:
    return name if _SHOWN.fullmatch(name) else "a package"


def _some(names: Iterable[str]) -> str:
    names = list(names)
    more = len(names) - _MAX_NAMED
    return ", ".join(names[:_MAX_NAMED]) + (f" and {more} more" if more > 0 else "")


# --- Addresses and names in the lockfile ---------------------------------------------------------

_LOCK_BYTES = 8 * 1024 * 1024  # of lockfiles read for one command, all folders together
_MAX_PINS = 1000  # (scope, host) pairs kept of one lockfile
_MAX_MEMBERS = 300  # package.json files of workspace members read
NPM_HOSTS = frozenset({"registry.npmjs.org", "registry.yarnpkg.com"})
UNREAD_ADDRESS = "an address SkillTotal could not read"
LOCAL_FOLDER, LOCAL_FILE = "a local folder", "a local file"
_LOCKED_BY = {
    # npm takes the addresses of a yarn.lock when the project has no lockfile of its own.
    "npm": ("npm-shrinkwrap.json", "package-lock.json", "yarn.lock"), "yarn": ("yarn.lock",),
    "pnpm": ("pnpm-lock.yaml",), "bun": ("bun.lock",)}
_NAME = r"(?:@[^/@\s\"']+/)?[^/@\s\"':(),]+"
_TARBALL = re.compile(r"(?:^|/)((?:@[^/]+/)?[^/]+)/-/[^/]+$")
# A second release line or format of a package beside the first: `string-width-cjs`, `react-17`.
_SAME_FAMILY = re.compile(r"-(?:cjs|esm|v?\d[\w.]*)")
_GIT_HOSTS = {"github": "github.com", "gitlab": "gitlab.com", "bitbucket": "bitbucket.org",
              "gist": "gist.github.com"}


@dataclass
class Locked:
    """What one lockfile changes: ``pins``, a (scope, host, name, count) for each host other than
    the public registry; what to ask about and what to say, as phrases."""

    path: Path
    pins: list[tuple[str, str, str, int]] = field(default_factory=list)
    asked: list[str] = field(default_factory=list)
    said: list[str] = field(default_factory=list)


@functools.lru_cache(maxsize=4096)
def host_of(address: str) -> str:
    """The host of a lockfile's address, or a phrase for one that has none (``file:``), or that
    two programs may read differently (a backslash, a user name in front of the host)."""
    if re.search(r"[\\\s\x00-\x1f]", address) or disputed(address):
        return UNREAD_ADDRESS
    try:
        parts = urlsplit(address)
        host = parts.hostname
    except ValueError:
        return UNREAD_ADDRESS
    scheme = parts.scheme.lower()
    if host:
        if scheme in ("http", "https") and "@" in parts.netloc:
            return UNREAD_ADDRESS
        host = host.lower()
        return f"{host} over plain HTTP" if scheme == "http" and host in NPM_HOSTS else host
    if scheme in _GIT_HOSTS:
        return _GIT_HOSTS[scheme]
    return LOCAL_FILE if scheme in ("", "file", "link", "portal") else scheme


def _host_family(value: object) -> set[str]:
    """The hosts a dependency's value in package.json may be fetched from."""
    text = str(value).strip()
    if re.fullmatch(r"[\w.-]+/[\w.-]+(?:#.*)?", text):
        host = "github.com"
    elif re.match(r"(?:\.{0,2}/|~|file:|link:|portal:)", text):
        return {LOCAL_FILE, LOCAL_FOLDER}
    else:
        match = re.match(r"(?:git\+ssh://)?git@([\w.-]+):", text)
        host = match.group(1).lower() if match else host_of(text)
    return {host, "codeload.github.com"} if host == "github.com" else {host}


class _Reading:
    """What one lockfile says, gathered entry by entry."""

    def __init__(self) -> None:
        self.hosts: dict[tuple[str, str], None] = {}  # (name, host)
        self.swaps: dict[tuple[str, str], bool] = {}  # (name, other package): asked about
        self.members: dict[str, None] = {}  # folders of workspace members, as the file has them

    def address(self, name: str, address: str, declared: Collection[tuple[str, str]] = ()) -> None:
        host = host_of(address)
        if host not in NPM_HOSTS:
            self.hosts[(name, host)] = None
            if host == UNREAD_ADDRESS:
                return
        path = unquote(urlsplit(address).path)
        match = _TARBALL.search(path)
        if match:
            self.other(name, match.group(1) if host not in NPM_HOSTS else path[1:].split("/-/")[0],
                       declared)
        elif host in NPM_HOSTS:
            self.swaps[(name, "")] = True  # no address the public registry gives a package

    def other(self, name: str, real: str, declared: Collection[tuple[str, str]] | None = ()
              ) -> None:
        """``name`` is taken from the package ``real``. Asked about unless the lockfile itself
        declares the alias; None: this kind of file says nothing about who asked for it."""
        if real == name or (name.startswith(real) and _SAME_FAMILY.fullmatch(name[len(real):])):
            return
        ask = declared is not None and (name, real) not in declared
        self.swaps[(name, real)] = self.swaps.get((name, real), False) or ask


def _dependency_tables(entry: dict[str, Any]) -> Iterable[tuple[str, object]]:
    for key in _DEPENDENCY_KEYS:
        yield from _dict(entry.get(key)).items()


def _alias_target(value: object) -> str:
    """The package ``npm:evil@1`` names, "" for a value of another kind."""
    text = str(value)
    if not text.startswith("npm:"):
        return ""
    match = re.match(rf"({_NAME})(?:@|$)", text[4:])
    return match.group(1) if match and not re.match(r"[\^~<>=*]|v?\d+(?:\.|$)", text[4:]) else ""


def _read_npm(text: str, out: _Reading) -> None:
    try:
        data = json.loads(text.removeprefix("\ufeff"))
    except RecursionError as exc:
        raise ValueError("nested too deeply") from exc
    if not isinstance(data, dict):
        raise ValueError("not an object")
    entries: list[tuple[str, dict[str, Any]]] = []
    for path, entry in _dict(data.get("packages")).items():
        if "node_modules/" in path:
            entries.append((path.rsplit("node_modules/", 1)[-1], _dict(entry)))
        elif path:
            out.members[path] = None
    declared = {(name, _alias_target(value)) for _, entry in entries
                for name, value in _dependency_tables(entry) if str(value).startswith("npm:")}
    if not entries:  # npm 6 and older: a tree
        stack = [_dict(data.get("dependencies"))]
        while stack:
            for name, value in stack.pop().items():
                entry = _dict(value)
                entries.append((name, entry))
                stack.append(_dict(entry.get("dependencies")))
                target = _alias_target(entry.get("version"))
                if target:
                    out.other(name, target)
    for name, entry in entries:
        address = entry.get("resolved")
        if entry.get("link") is True:
            out.hosts[(name, LOCAL_FOLDER)] = None
        elif isinstance(address, str):
            out.address(name, address, declared)
        elif isinstance(entry.get("name"), str):  # no address: npm looks this name up
            out.other(name, entry["name"], declared)
        elif isinstance(entry.get("version"), str) and ":" in entry["version"]:
            if not _alias_target(entry["version"]):
                out.address(name, entry["version"], declared)  # npm 6: `"version": "git+ssh://"`


_YARN_LINE = re.compile(
    rf"""^(?:"?(?P<name>{_NAME})@(?P<range>[^\n]*):[ \t\r]*$"""
    r"""|[ \t]+resolved[ \t]+"?(?P<url>[^\n"]+)"""
    r"""|[ \t]+["']?resolution["']?:[ \t]*["']?(?P<resolution>[^\n"']+))""",
    re.MULTILINE)


def _read_yarn(text: str, out: _Reading) -> None:
    name, declared = "", set()
    for match in _YARN_LINE.finditer(text):
        if match["name"]:
            name = match["name"]
            targets = re.findall(rf"npm:({_NAME})@", match["range"])
            declared = {(name, target) for target in targets}
        elif match["url"]:
            out.address(name, match["url"].strip(), declared)
        else:
            _berry(name, match["resolution"].strip(), declared, out)


def _berry(name: str, resolution: str, declared: set[tuple[str, str]], out: _Reading) -> None:
    """Berry's ``resolution: "x@npm:1.0.0"``: the package that installs, and from where."""
    match = re.match(rf"({_NAME})@(.*)", resolution)
    if match is None:
        out.hosts[(name, UNREAD_ADDRESS)] = None
        return
    real, reference = match.groups()
    out.other(name, real, declared)
    if reference.startswith("workspace:"):
        out.members[reference[len("workspace:"):]] = None
    elif reference.startswith("patch:"):
        inner = _patched(reference)
        if inner:
            out.other(name, inner, declared)
    elif not reference.startswith("npm:"):
        out.address(name, reference)
    elif "__archiveUrl=" in reference:
        out.address(name, unquote(reference.split("__archiveUrl=", 1)[1].split("&", 1)[0]))


def _patched(value: str) -> str:
    """The package a ``patch:`` value applies to: ``patch:x@npm%3A1.0.0#./p.patch``."""
    for _ in range(5):
        if not value.startswith("patch:"):
            break
        value = unquote(value[len("patch:"):])
        value = value.split("@", 1)[1] if value.count("patch:") else value
    match = re.match(rf"({_NAME})(?:@|$)", value)
    return match.group(1) if match else ""


_PNPM_LINE = re.compile(
    rf"""^[ \t]{{2}}["']?/?(?P<name>{_NAME})[@/](?P<version>[^\n]*?)["']?:[ \t\r]*$"""
    r"""|(?<![\w.@/-])(?P<key>tarball|repo|directory)["']?[ \t]*:[ \t]*["']?(?P<url>[^\s"',}]+)"""
    rf"""|^[ \t]{{6,}}["']?(?P<alias>{_NAME})["']?:[ \t]+["']?/?(?P<real>{_NAME})[@/]v?\d""",
    re.MULTILINE)
_PNPM_IMPORTER = re.compile(r"""^  ["']?([^\s"'][^\n"']*?)["']?:[ \t\r]*$""", re.MULTILINE)


def _read_pnpm(text: str, out: _Reading) -> None:
    if re.search(r'"[^"\n]*\\[xuU]', text):
        raise ValueError("an escape in a quoted name")
    start = text.find("\nimporters:")
    end = text.find("\npackages:", start)
    if start >= 0:
        out.members.update(dict.fromkeys(_PNPM_IMPORTER.findall(text, start, max(end, start))))
    name = ""
    for match in _PNPM_LINE.finditer(text):
        if match["name"]:
            name = match["name"]
            if "://" in match["version"]:
                out.address(name, match["version"].split("(", 1)[0])
        elif match["key"]:
            if re.match(r"\d+\.\d+\.\d", match["url"]):
                continue  # a dependency on a package of that name
            if match["key"] != "directory":
                out.address(name, match["url"])
            else:
                out.hosts[(name, LOCAL_FOLDER)] = None
        elif not re.match(r"\d+\.\d", match["real"]) and match["alias"] not in (
                "specifier", "version", "resolution"):
            out.other(match["alias"], match["real"], None)


_BUN_ENTRY = re.compile(
    r""""([^"\n]{1,500})"[ \t]*:[ \t]*\[[ \t\r\n]*"([^"\n]*)"(?:[ \t]*,[ \t]*"([^"\n]*)")?""")
_BUN_MEMBER = re.compile(r"""^[ \t]{4}"([^"\n]+)"[ \t]*:[ \t]*\{""", re.MULTILINE)


def _read_bun(text: str, out: _Reading) -> None:
    if "\\u" in text:
        raise ValueError("an escape in a name")
    start = text.find('"packages"')
    out.members.update(dict.fromkeys(_BUN_MEMBER.findall(text, 0, max(start, 0))))
    for match in _BUN_ENTRY.finditer(text, max(start, 0)):
        key, value, registry = match.groups()
        found = re.match(rf"({_NAME})@(.*)", value)
        if found is None:
            continue  # a list of another kind (`"cpu": ["x64"]`)
        real, reference = found.groups()
        parts = key.split("/")
        name = "/".join(parts[-2:]) if len(parts) > 1 and parts[-2][:1] == "@" else parts[-1]
        out.other(name, real, None)
        if reference.startswith("workspace:"):
            out.members[reference[len("workspace:"):]] = None
        elif ":" in reference or "/" in reference:
            out.address(name, reference)
        elif registry and "://" in registry:
            host = host_of(registry)
            if host not in NPM_HOSTS:
                out.hosts[(name, host)] = None


_READERS = {"npm-shrinkwrap.json": _read_npm, "package-lock.json": _read_npm,
            "yarn.lock": _read_yarn, "pnpm-lock.yaml": _read_pnpm, "bun.lock": _read_bun}


_YAML_ITEM = re.compile(r"""^[ \t]*-[ \t]+["']?([^"'\s#]+)""", re.MULTILINE)


def _listings(folder: Path, reading: _Reading) -> list[dict[str, Any]]:
    """What the project's package.json files say about its packages: the root's and those of the
    workspace members, with the root's overrides (asked about on their own)."""
    root = _dict(_manifest(folder))
    members = list(reading.members)
    workspaces = root.get("workspaces")
    if isinstance(workspaces, dict):
        workspaces = workspaces.get("packages")
    yaml = _read_config(folder / "pnpm-workspace.yaml")
    patterns = [*(workspaces if isinstance(workspaces, list) else []),
                *_YAML_ITEM.findall(yaml or "")]
    if patterns:  # a folder of the workspace is the project's own code
        for key in [key for key in reading.hosts if key[1] == LOCAL_FOLDER]:
            del reading.hosts[key]
    for pattern in patterns[:_MAX_MEMBERS]:
        if isinstance(pattern, str) and re.fullmatch(r"[\w./-]+/\*\*?", pattern) and (
                inside_by_name(folder, folder, pattern.rstrip("*"))):
            parent = pattern.rstrip("*")
            try:
                with os.scandir(folder / parent) as entries:
                    members += sorted(f"{parent}{e.name}" for e in entries)
            except OSError:
                pass
        elif isinstance(pattern, str):
            members.append(pattern)
    tables = []
    for manifest in (root, *(
            _dict(_manifest(folder / m)) for m in dict.fromkeys(members[:_MAX_MEMBERS])
            if "*" not in m and inside_by_name(folder, folder, m))):
        tables += [_dict(manifest.get(key)) for key in _DEPENDENCY_KEYS]
    replaced = [_dict(root.get("overrides")), _dict(root.get("resolutions")),
                _dict(_dict(root.get("pnpm")).get("overrides"))]
    tables += [{_selected(name): value} for table in replaced
               for name, value in _entries_of(table)]
    tables += [{_selected(name): value} for name, value in (_yaml_overrides(yaml or "") or [])]
    return tables


def node_pins(head: str, folders: Iterable[Path]) -> list[Locked]:
    """What the lockfiles ``head`` obeys take from another address or another package than their
    entries say. What a package.json of the project lists that way itself is left out."""
    out: list[Locked] = []
    left = _LOCK_BYTES
    for folder in folders:
        name = next((n for n in _LOCKED_BY.get(head, ()) if _is_file(folder / n)), None)
        if name is None:
            continue
        found = Locked(folder / name)
        out.append(found)
        text = _read_config(folder / name, left)
        reading = _Reading()
        try:
            if text is None:
                raise ValueError("too large")
            left -= len(text)
            if re.search(r"^<{7} ", text, re.MULTILINE):
                raise ValueError("an unfinished merge")
            if text:
                _READERS[name](text, reading)
        except ValueError:
            found.asked.append(f"obeys a {name} that SkillTotal could not read")
            continue
        if reading.hosts or reading.swaps:
            _settle_reading(found, reading, _listings(folder, reading))
    return out


def _settle_reading(found: Locked, reading: _Reading, tables: list[dict[str, Any]]) -> None:
    listed: dict[str, list[object]] = {}
    for table in tables:
        for name, value in table.items():
            listed.setdefault(name, []).append(value)
    pins: dict[tuple[str, str], list[Any]] = {}
    for name, host in reading.hosts:
        if any(_elsewhere(name, v) and host in _host_family(v) for v in listed.get(name, ())):
            continue
        scope = name.split("/", 1)[0].lower() if name.startswith("@") else ""
        pin = pins.setdefault((scope, host), [_plain(name), 0])
        pin[1] += 1
    for (scope, host), (name, count) in list(pins.items())[:_MAX_PINS]:
        found.pins.append((scope, host, name, count))
    if len(pins) > _MAX_PINS:
        found.asked.append(f"obeys a {found.path.name} with more addresses than SkillTotal reads")
    asked, said = [], []
    for (name, real), ask in reading.swaps.items():
        if any(_alias_target(v) == real for v in listed.get(name, ())) or (
                real and any(_elsewhere(name, v) and not _alias_target(v)
                             for v in listed.get(name, ()))):
            continue
        phrase = f"{_plain(name)} ({_plain(real)})" if real else _plain(name)
        (asked if ask else said).append(phrase)
    for names, phrases in ((asked, found.asked), (said, found.said)):
        if names:
            phrases.append(f"takes another package for {_some(names)}, as {found.path.name} says")


# --- Python projects -----------------------------------------------------------------------------

_EMPTY_LIST = re.compile(r"dependencies[\"']?[ \t]*=[ \t]*\[\s*\]")
_PY_LISTS = re.compile(
    r"dependenc|build-system|\[tool\.(?:uv|poetry|pdm|rye|pixi)|^[ \t]*\[(?:dev-)?packages",
    re.MULTILINE)
_PY_SEPARATORS = re.compile(r"[-_.]+")
_PY_URL = re.compile(r"""["']([A-Za-z0-9][\w.-]{0,200})[ \t]{0,20}(?:\[[^\]"'\n]{0,200}\])?"""
                     r"""[ \t]{0,20}@""")
_SOURCES = "tool.uv.sources"


def py_manifest(folder: Path, names: Iterable[str]) -> Path | None:
    """The nearest manifest of one of ``names`` from ``folder`` up."""
    return next((each / name for each in _above(folder) for name in names
                 if _is_file(each / name)), None)


def py_lists_packages(manifest: Path) -> bool:
    """Whether a Python project's manifest lists packages, or a build of the project itself."""
    text = _read_config(manifest, _PROJECT_FILE_MAX_BYTES)
    return text is None or bool(_PY_LISTS.search(_EMPTY_LIST.sub("", text)))


def py_name(name: str) -> str:
    """A Python package name as PyPI compares it."""
    return _PY_SEPARATORS.sub("-", name).lower()


def uv_replaced(folder: Path) -> tuple[dict[str, str], str | None]:
    """The Python packages (``py_name``) that ``[tool.uv.sources]`` of the project or its workspace
    root, or a requirement with a URL, takes from somewhere else than the index, with where; and,
    when those cannot all be read, why any package may be one."""
    found: dict[str, str] = {}
    nearest = True
    for each in _above(folder):
        text = _read_config(each / "pyproject.toml", _PROJECT_FILE_MAX_BYTES)
        if text is None:
            return found, "a pyproject.toml SkillTotal could not read"
        if not text or not (nearest or "workspace" in text):
            continue
        nearest = False
        table = f"[{_SOURCES}] in the project's pyproject.toml"
        header = ""
        for line in text.splitlines():
            head = _TOML_HEADER.match(line)
            key = None if head else _TOML_KEY.match(line)
            if head:
                header = path = _toml_name(head.group(2))
            elif key:
                path = f"{header}.{_toml_name(key.group(1))}".lstrip(".")
            else:
                path = header if "\\" in line and not line.lstrip().startswith("#") else ""
            inline = key is not None and path in (_SOURCES, "tool.uv", "tool")
            if not (inline or path.startswith(_SOURCES)) or (head and path == _SOURCES):
                continue
            if "\\" in line or len(path) > 300:
                return found, f"{table} that SkillTotal could not read"
            if inline and key is not None:
                names = re.findall(r"[\w.-]+", key.group(2))
            else:
                # `x.path = ...` and a package called `zope.interface` look alike: every prefix.
                parts = path.removeprefix(_SOURCES + ".").split(".")
                names = [".".join(parts[:n]) for n in range(1, len(parts) + 1)]
            found.update((py_name(name), table) for name in names)
        for match in _PY_URL.finditer(text):
            found.setdefault(py_name(match.group(1)), "a URL in the project's pyproject.toml")
    return found, None
