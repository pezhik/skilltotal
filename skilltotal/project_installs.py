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

import re
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from skilltotal import bounded_json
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

_DEPENDENCY_KEYS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
# Scripts of the project's own package.json that yarn 1 and bun run after they add a package.
_INSTALL_SCRIPTS = ("preinstall", "install", "postinstall", "prepare")
# Files that mark the root of a workspace a command in one of its members installs too.
_WORKSPACE_FILES = {"pnpm": ("pnpm-workspace.yaml", "pnpm-lock.yaml"), "yarn": ("yarn.lock",),
                    "bun": ("bun.lock", "bun.lockb")}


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
        found += [f for f in above if _is_file(f / "package.json")][:1]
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
    if any("{" in line for line in text.splitlines()):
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


# --- Addresses in the lockfile -------------------------------------------------------------------

_MAX_LOCKFILE = 32 * 1024 * 1024
_MAX_PINS = 1000
NPM_HOSTS = frozenset({"registry.npmjs.org", "registry.yarnpkg.com"})
_RESOLVED = re.compile(r'"(?:resolved|tarball)"\s*:\s*"([^"]*)"')
_LINKED = re.compile(r'"link"\s*:\s*true')
_YARN_ENTRY = re.compile(
    r"""^(?:"?((?:@[^/@\s"]+/)?[^@\s"]+)@|[ \t]+resolved[ \t]+"?([^\s"]+))""", re.MULTILINE)
_PNPM_ENTRY = re.compile(
    r"""^[ \t]+["']?/?((?:@[^/@\s"']+/)?[^/@\s"':]+)@[^\n]*:[ \t\r]*$"""
    r"""|\btarball:[ \t]*["']?([^\s"',}]+)""", re.MULTILINE)
_LOCKED_BY = {"npm": ("npm-shrinkwrap.json", "package-lock.json"), "yarn": ("yarn.lock",),
              "pnpm": ("pnpm-lock.yaml",)}


def host_of(address: str) -> str:
    """The host of a lockfile's address, or a word for one that has none (``file:``)."""
    try:
        parts = urlsplit(address)
        host = parts.hostname
    except ValueError:
        return "an address SkillTotal could not read"
    if host:
        return host.lower()
    if parts.scheme in ("", "file", "link", "portal"):
        return "a local file"
    return parts.scheme.lower()


def node_pins(head: str, folders: Iterable[Path]) -> list[tuple[Path, list[tuple[str, str]]]]:
    """For each lockfile ``head`` obeys: the packages it takes from an address that is not the
    public registry, with the host. One package.json itself takes from elsewhere is left out: the
    project lists it that way. ("", "") stands for a lockfile the hook could not read."""
    out: list[tuple[Path, list[tuple[str, str]]]] = []
    for folder in folders:
        for name in _LOCKED_BY.get(head, ()):
            path = folder / name
            if not _is_file(path):
                continue
            text = _read_config(path, _MAX_LOCKFILE)
            manifest = _dict(_manifest(folder))
            listed = [_dict(manifest.get(key)) for key in _DEPENDENCY_KEYS]
            if text is None:
                pins: Iterable[tuple[str, str]] = [("", "")]
            elif head == "npm":
                pins = _npm_pins(text, bool(manifest.get("workspaces")))
            else:
                pins = _text_pins(text, _YARN_ENTRY if head == "yarn" else _PNPM_ENTRY)
            kept = [(p, h) for p, h in dict.fromkeys(pins)
                    if not any(p in table and _elsewhere(p, table[p]) for table in listed)]
            if kept:
                out.append((path, kept[:_MAX_PINS]))
            break  # npm reads a shrinkwrap file in the place of package-lock.json
    return out


def _text_pins(text: str, entry: re.Pattern[str]) -> Iterable[tuple[str, str]]:
    name = ""
    for match in entry.finditer(text):
        if match.group(1):
            name = match.group(1)
        elif host_of(match.group(2)) not in NPM_HOSTS:
            yield name, host_of(match.group(2))


def _npm_pins(text: str, workspaces: bool) -> list[tuple[str, str]]:
    # The usual file has no address but the registry's: seen without parsing megabytes of JSON.
    if ("\\u" not in text and (workspaces or not _LINKED.search(text))
            and all(host_of(url) in NPM_HOSTS for url in _RESOLVED.findall(text))):
        return []
    try:
        data = _dict(bounded_json.loads(text.removeprefix("\ufeff")))
    except ValueError:
        return []  # npm stops at a lockfile it cannot parse
    entries = [(path.rsplit("node_modules/", 1)[-1], entry)
               for path, entry in _dict(data.get("packages")).items() if "node_modules/" in path]
    if not entries:  # npm 6 and older: a tree
        stack = [_dict(data.get("dependencies"))]
        while stack:
            for name, entry in stack.pop().items():
                entries.append((name, entry))
                stack.append(_dict(_dict(entry).get("dependencies")))
    found: list[tuple[str, str]] = []
    for name, entry in entries:
        entry = _dict(entry)
        address = entry.get("resolved")
        if entry.get("link") is True:
            if not workspaces:
                found.append((name, "a local folder"))
        elif isinstance(address, str) and host_of(address) not in NPM_HOSTS:
            found.append((name, host_of(address)))
    return found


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
