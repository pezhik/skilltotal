"""What installing one named package in a project brings in besides that package.

``npm install x`` in a project installs ``x`` and everything the project's ``package.json`` lists,
exactly like ``npm install``, and it obeys the project's settings: code they load runs
(``node-options`` in ``.npmrc``, ``.pnpmfile.cjs``, ``yarnPath``), and they can put another package
in the place of the one named (``overrides``, an existing ``"x": "file:./x.tgz"``). pnpm, yarn, bun,
uv, poetry, pdm, pipenv, rye and pixi do the same with their own files. The agent hook scans the
package the command names, so it asks this module what else the project adds:

* ``lists_packages``: the manifest an install without a name would read, when it lists anything;
* ``runs_code``: what the project's settings load, as phrases for the console line;
* ``replaced``: where the project takes a named package from instead of the registry.

Only files of the project are read, each a regular file within the hook's size bounds, with plain
text searches: nothing here runs or resolves anything. A file too large to read counts as listing
packages. Pure library code.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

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
        yaml = _read_config(folder / "pnpm-workspace.yaml") or ""
        if not _YAML_REPLACES.search(yaml):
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
