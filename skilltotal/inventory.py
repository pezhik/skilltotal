"""Discover AI agent components already installed on this machine.

Reads the configuration files of common agent hosts (Claude Desktop, Claude Code with its plugins
and an organization's managed-mcp.json, Cursor, Windsurf, VS Code, Gemini CLI), the local
skills directories and the editors' extension folders, enumerates the MCP servers, plugins,
skills and editor extensions they hold, and derives a
*scannable source* (an ``npm:`` / ``pypi:`` spec, a git URL or a local path) for each, which the
CLI then runs through the normal engine. This is pure discovery: it only reads config files,
never launches anything.

What a server's launch command installs is read by the same parser the Claude Code hook uses
(``agent_hook.parse_installs``), so ``cmd /c npx -y pkg``, a pinned ``pkg@1.2.3`` and ``uvx --from
git+https://...`` mean here what they mean there. A config entry's inline secrets (``env`` values,
an ``Authorization`` header, a key in a URL) are run through the secrets scanner and reported
redacted.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from skilltotal import bounded_json, jsonc
from skilltotal.file_index import is_link, is_regular_file
from skilltotal.untrusted_path import (
    inside_by_name,
    is_network_or_device,
    path_is_dir,
    path_is_file,
)

# MCP server command launchers -> package ecosystem.
_NPM_LAUNCHERS = {"npx", "npm", "pnpm", "pnpx", "bunx", "yarn"}
_PYPI_LAUNCHERS = {"uvx", "uv", "pipx"}
_SCRIPT_RUNNERS = {"node", "deno", "bun", "python", "python3", "py", "ts-node", "tsx"}
# argv tokens that are flags / sub-commands, not a script path.
_SKIP_ARG_TOKENS = {"-y", "--yes", "-q", "run", "tool", "exec", "--", "-m", "x", "dlx"}
# Claude Code's ~/.claude/settings.json is not read: it holds permissions, hooks and which project
# servers to enable, not server definitions (those live in ~/.claude.json and .mcp.json).


@dataclass
class DiscoveredComponent:
    host: str          # which agent app declared it (e.g. "Claude Desktop")
    name: str          # server/skill/plugin name as configured
    kind: str          # "mcp_server" | "skill" | "plugin" | "editor_extension"
    source: str | None  # scannable source (npm:/pypi:/git URL/local path) or None
    scannable: bool
    note: str = ""     # why not scannable, or extra context
    config: str = ""   # the config file it came from
    risky: bool = False  # its launch command itself is risky (runs a downloaded script)
    # Inline secrets in its config entry, redacted (the secrets scanner's evidence snippets).
    secrets: list[str] = field(default_factory=list)
    remote: bool = False  # served from a URL: no code on this machine to scan
    this_tool: bool = False  # SkillTotal's own MCP server (`skilltotal mcp`)
    version: str = ""  # an editor extension's manifest version (for the AI-BOM)
    remote_host: str = ""  # a remote server's host name, without the rest of its address


# The notes for a remote server and for SkillTotal's own MCP server (see DiscoveredComponent).
REMOTE_NOTE = "remote server (not scannable)"
THIS_TOOL_NOTE = "this scanner (skilltotal mcp)"
BIG_FOLDER_NOTE = "too many skills or files in it to list one by one: listed as one component"
_NETWORK_NOTE = "not scanned: it is on a network share or a device path"
_WIDE_FOLDER_NOTE = "not scanned: its folder is the home folder or a disk's root"
# How SkillTotal's own MCP server is started: the console script, `python -m`, or the published
# package run by a launcher (`uvx skilltotal mcp`, `npx -y skilltotal@1.2.3 mcp`).
_OWN_PACKAGE = re.compile(r"(?:npm|pypi):skilltotal(?:@[\w.+-]+)?", re.IGNORECASE)
_PYTHONS = {"python", "python3", "py"}


def _is_this_tool(command: str, args: list[str]) -> bool:
    """Whether a server entry starts SkillTotal's own MCP server. A program named by a path (a
    `./skilltotal` committed to a repository) is not this tool, nor is a package from another index
    or a git URL: the parser names those differently, and they are scanned or reported as usual."""
    if "/" in command or "\\" in command:
        name = ""  # a launcher by path (`C:\\...\\npx.cmd`) still goes through the parser below
    else:
        name = command.lower()
        name = name[:-4] if name.endswith(".exe") else name
    if name == "skilltotal" and args[:1] == ["mcp"]:
        return True
    if name in _PYTHONS and args[:3] == ["-m", "skilltotal", "mcp"]:
        return True
    if "mcp" not in args:
        return False
    from skilltotal.agent_hook import parse_installs

    installs = parse_installs(" ".join(_quote(w) for w in [command, *args]), "bash")
    return len(installs) == 1 and bool(installs[0].source) and bool(
        _OWN_PACKAGE.fullmatch(installs[0].source or ""))


@dataclass(frozen=True)
class _Location:
    host: str
    path: Path
    keys: tuple[str, ...] = ("mcpServers",)  # where servers sit in the file; dots go deeper
    own: bool = True  # the person's (or their administrator's) file, not a repository's


def _config_locations(home: Path, project: Path | None,
                      env: Mapping[str, str]) -> list[_Location]:
    """Config files that can define MCP servers, across platforms. Existence checked by caller."""
    appdata = Path(env["APPDATA"]) if env.get("APPDATA") else home / "AppData" / "Roaming"
    mac = home / "Library" / "Application Support"
    vscode = ("servers", "mcpServers")
    locs = [
        _Location("Claude Desktop", appdata / "Claude" / "claude_desktop_config.json"),
        _Location("Claude Desktop", mac / "Claude" / "claude_desktop_config.json"),
        _Location("Claude Desktop", home / ".config" / "Claude" / "claude_desktop_config.json"),
        _Location("Cursor", home / ".cursor" / "mcp.json"),
        _Location("Windsurf", home / ".codeium" / "windsurf" / "mcp_config.json"),
        _Location("Gemini CLI", home / ".gemini" / "settings.json"),
    ]
    for edition in ("Code", "Code - Insiders"):
        for base in (appdata, mac, home / ".config"):
            user = base / edition / "User"
            locs.append(_Location("VS Code", user / "mcp.json", vscode))
            locs.append(_Location("VS Code", user / "settings.json", ("mcp.servers",)))
    if project is not None:
        locs += [
            _Location("Claude Code (project)", project / ".mcp.json", own=False),
            _Location("Cursor (project)", project / ".cursor" / "mcp.json", own=False),
            _Location("VS Code (project)", project / ".vscode" / "mcp.json", vscode, own=False),
        ]
    return locs


def _managed_mcp_files(env: Mapping[str, str]) -> list[Path]:
    """Claude Code's organization-wide ``managed-mcp.json`` (same format as ``.mcp.json``), which
    an administrator deploys to a system path; its servers load for every user of the machine."""
    program_files = Path(env.get("ProgramFiles") or env.get("PROGRAMFILES")
                         or r"C:\Program Files")
    return [
        Path("/Library/Application Support/ClaudeCode/managed-mcp.json"),
        Path("/etc/claude-code/managed-mcp.json"),
        program_files / "ClaudeCode" / "managed-mcp.json",
    ]


def _claude_dir(home: Path, env: Mapping[str, str]) -> Path:
    """Claude Code's configuration folder: ``~/.claude``, or CLAUDE_CONFIG_DIR."""
    return Path(env["CLAUDE_CONFIG_DIR"]) if env.get("CLAUDE_CONFIG_DIR") else home / ".claude"


def _claude_json_files(home: Path, env: Mapping[str, str]) -> list[Path]:
    """Claude Code's user config (user and local-scope MCP servers)."""
    files = [home / ".claude.json"]
    if env.get("CLAUDE_CONFIG_DIR"):
        files.insert(0, _claude_dir(home, env) / ".claude.json")
    return files


def _skill_dirs(home: Path, project: Path | None,
                env: Mapping[str, str]) -> list[tuple[str, Path]]:
    dirs = [("Claude skills", _claude_dir(home, env) / "skills")]
    if project is not None:
        dirs.append(("Claude skills (project)", project / ".claude" / "skills"))
    return dirs


_NESTED_DEPTH = 4  # the sync client leaves a replaced skill in <account>/.staging/<n>/<name>
_NESTED_ENTRIES = 5000  # files and folders looked at in one entry of a skills folder
_NESTED_SKILLS = 200  # listed one by one in it: more would crowd out every other component
# A sync client's own mark in a dot file: a date, an id, a counter. Nothing that could be a command.
_BOOKKEEPING = re.compile(rb"[\w\s:.,+-]{0,256}")
_MARK = re.compile(r"[\w:.+-]{0,64}", re.ASCII)  # one in its manifest: a single word
_WORD = re.compile(r"[^\W_]+")
# What one inventory does to recognise a sync client's files, whatever the skills folders hold. A
# real folder of 15 skills takes 3 files and 0.3 MiB.
_SYNC_FILES = 64
_SYNC_BYTES = 4 << 20
_SYNC_ENTRIES = 500  # skills named in one manifest


@dataclass
class _SyncBudget:
    """What is left to spend. When it is gone, no file is the sync client's any more, so its
    folder is listed whole and the scan reads it."""
    files: int = _SYNC_FILES
    size: int = _SYNC_BYTES

    def read(self, path: Path) -> bytes | None:
        """The file, or None when it is a link, a pipe or over what is left."""
        if not is_regular_file(path) or path.stat().st_size > self.size:
            return None
        with path.open("rb") as handle:
            data = handle.read(self.size + 1)
        if len(data) > self.size:
            return None
        self.size -= len(data)
        return data


def _is_sync_manifest(path: Path, budget: _SyncBudget) -> bool:
    """The sync client's list of the skills beside it, and nothing more. Any other file of that
    name is read by the scan of the folder: a nested skill can send the agent to it."""
    raw = budget.read(path)
    if raw is None:
        return False
    try:
        data, cut = bounded_json.loads_cut(raw, object_pairs_hook=_no_key_twice)
    except ValueError:
        return False
    if cut or not isinstance(data, dict) or not data.keys() <= {"lastUpdated", "skills"} \
            or not isinstance(data.get("lastUpdated", 0), int) \
            or not isinstance(data.get("skills"), list) or len(data["skills"]) > _SYNC_ENTRIES:
        return False
    named: set[str] = set()
    try:
        return all(_is_sync_entry(entry, path.parent, named, budget) for entry in data["skills"])
    except (OSError, UnicodeEncodeError):  # a skill it names is not there, or no text at all
        return False


def _no_key_twice(pairs: list[tuple[str, object]]) -> dict[str, object]:
    if len(dict(pairs)) != len(pairs):
        raise ValueError("a key is given twice")  # only the last one would be seen here
    return dict(pairs)


def _is_sync_entry(entry: object, folder: Path, named: set[str], budget: _SyncBudget) -> bool:
    """One skill of the list, given once: short marks, and a description its own SKILL.md also
    gives, where it is scanned."""
    if not isinstance(entry, dict) or not all(isinstance(v, str) for v in entry.values()) \
            or not entry.keys() <= {"skillId", "name", "description", "source", "updatedAt"}:
        return False
    marks = (v for k, v in entry.items() if k != "description")
    if not all(_MARK.fullmatch(mark) for mark in marks):
        return False
    name = entry.get("name", "")
    if name.lower() in named:
        return False
    named.add(name.lower())
    words = _WORD.findall(entry.get("description", ""))
    if not words:
        return not entry.get("description")
    if not re.fullmatch(r"[\w-][\w.-]*", name):
        return False
    skill = folder / name / "SKILL.md"
    raw = None if is_link(skill.parent) else budget.read(skill)
    if raw is None:
        return False
    text = _WORD.findall(raw.decode("utf-8", errors="replace"))
    return f" {' '.join(words)} " in f" {' '.join(text)} "


def _is_sync_mark(path: Path, budget: _SyncBudget) -> bool:
    """A file the sync client keeps for itself: its manifest, or a short mark in a dot file. The
    rules have the last word: a text they find something in is the folder's, whatever its shape."""
    if budget.files <= 0 or not (path.name == "manifest.json" or path.name.startswith(".")):
        return False
    budget.files -= 1  # each is scanned
    if path.name == "manifest.json":
        shaped = _is_sync_manifest(path, budget)
    elif path.stat().st_size > 256:
        shaped = False
    else:
        mark = budget.read(path)
        shaped = mark is not None and _BOOKKEEPING.fullmatch(mark) is not None
    return shaped and _scans_clean(path)


def _scans_clean(path: Path) -> bool:
    from skilltotal.collector import CollectionError
    from skilltotal.engine import analyze

    try:
        return analyze(str(path)).risk_score == 0
    except CollectionError:
        return False


def _nested_skills(folder: Path, budget: _SyncBudget) -> tuple[list[Path], bool, str]:
    """The skills inside a folder that is no skill itself, such as the one Claude syncs account
    skills into, and whether the folder must still be listed as well: it holds a file that belongs
    to none of them. A folder with a link in it, or over a limit, stays one component; the note
    says the latter."""
    skills: list[Path] = []
    whole = False
    pending, seen = [(folder, 0)], 0
    while pending:
        current, depth = pending.pop()
        try:
            entries = sorted(current.iterdir())
            seen += len(entries)
            if seen > _NESTED_ENTRIES:
                return [], True, BIG_FOLDER_NOTE
            if any(is_link(entry) for entry in entries):
                return [], True, ""
            if any(entry.name.lower() == "skill.md" for entry in entries):
                skills.append(current)
                if len(skills) > _NESTED_SKILLS:
                    return [], True, BIG_FOLDER_NOTE
                continue
            for entry in entries:
                if entry.is_dir():
                    if depth < _NESTED_DEPTH:
                        pending.append((entry, depth + 1))
                    else:
                        whole = True
                elif not whole and not _is_sync_mark(entry, budget):
                    whole = True
        except OSError:
            return [], True, ""
    return sorted(skills), whole or not skills, ""


def _skills_in(folder: Path, budget: _SyncBudget) -> list[tuple[str, Path, str]]:
    """(name, folder, note) for each skill in one entry of a skills folder."""
    nested, whole, note = _nested_skills(folder, budget)
    if nested == [folder] or not nested:
        return [(folder.name, folder, note)]
    names = [f"{folder.name}/{skill.name}" for skill in nested]
    found = [(name if names.count(name) == 1
              else f"{folder.name}/{skill.relative_to(folder).as_posix()}", skill, "")
             for name, skill in zip(names, nested, strict=True)]
    return found + ([(folder.name, folder, "")] if whole else [])


def _links_out_of(path: Path, root: Path) -> bool:
    """True when ``path`` resolves (through links or junctions) outside ``root``."""
    try:
        path.resolve().relative_to(root.resolve())
    except (OSError, ValueError):
        return True
    return False


def _quote(word: str) -> str:
    """``word`` as one bash word (POSIX single quotes)."""
    return "'" + word.replace("'", "'\\''") + "'"


def _from_parser(command: str, args: list[str]) -> tuple[str | None, str, bool] | None:
    """What the hook's parser says this command installs: (source, note, risky), or None when it
    finds nothing to install (a local script, an unknown program)."""
    from skilltotal.agent_hook import GIT_CLONE, SCRIPT, parse_installs

    installs = parse_installs(" ".join(_quote(w) for w in [command, *args]), "bash")
    scripts = [i for i in installs if i.unchecked == SCRIPT]
    if scripts:
        does = "; ".join(dict.fromkeys(i.does or "" for i in scripts))
        return None, f"risky: {does} each time it starts (not scanned)", True
    sources = [i.source for i in installs if i.source]
    if sources:
        more = f"; it also installs {', '.join(sources[1:])}" if len(sources) > 1 else ""
        return sources[0], more.lstrip("; "), False
    unverifiable = [i.unverifiable for i in installs if i.unverifiable]
    if unverifiable:
        return None, f"not scanned: {unverifiable[0]}", False
    others = [i.does for i in installs if i.unchecked and i.unchecked != GIT_CLONE and i.does]
    if others:
        return None, f"not scanned: it {others[0]}", False
    return None


def derive_source(server: dict, config_dir: Path, plugin_root: Path | None = None
                  ) -> tuple[str | None, str]:
    """Map an mcpServers entry to a scannable source. Returns (source, note)."""
    source, note, _ = _derive(server, config_dir, plugin_root)
    return source, note


def _derive(server: object, config_dir: Path, plugin_root: Path | None = None, *,
            own: bool = False) -> tuple[str | None, str, bool]:
    """(source, note, risky) for one server entry. Unless the config is the person's ``own``, a
    path in it that names a network share or a device is not looked up: a project's ``.mcp.json``
    is read when a session starts, before anyone agreed to anything."""
    if not isinstance(server, dict):
        return None, "unrecognized entry", False
    # Remote transports (SSE/HTTP) — nothing local to scan.
    url = server.get("url") or server.get("httpUrl") or server.get("serverUrl")
    if url:
        return None, REMOTE_NOTE, False

    def expand(text: str) -> str:
        return text.replace("${CLAUDE_PLUGIN_ROOT}", str(plugin_root)) if plugin_root else text

    command = expand(str(server.get("command", "")).strip())
    raw_args = server.get("args", [])
    args = [expand(str(a)) for a in raw_args if isinstance(a, (str, int))] if isinstance(
        raw_args, list) else []
    if not command:
        return None, "no command", False
    if _is_this_tool(command, args):
        return None, THIS_TOOL_NOTE, False

    parsed = _from_parser(command, args)
    if parsed is not None:
        return parsed

    base = Path(command).name.lower()
    base = base[:-4] if base.endswith(".exe") else base
    if base in _NPM_LAUNCHERS:
        return None, "no npm package in args", False
    if base in _PYPI_LAUNCHERS:
        return None, "no pypi package in args", False
    if base in _SCRIPT_RUNNERS:
        remote = [] if own else [a for a in args if _path_like(a) and is_network_or_device(a)]
        script = _first_local_path([a for a in args if a not in remote], config_dir)
        if script is None:
            return None, _NETWORK_NOTE if remote else "no local script in args", False
        return _local_source(script, script.parent)

    # A direct path to an executable/script.
    if not own and is_network_or_device(command):
        return None, _NETWORK_NOTE, False
    p = _resolve(command, config_dir)
    if p is not None and (path_is_dir(p) or path_is_file(p)):
        return _local_source(p, p if path_is_dir(p) else p.parent)
    return None, f"unsupported launcher '{command}'", False


def _local_source(path: Path, folder: Path) -> tuple[str | None, str, bool]:
    """The source for a server at ``path``: its ``folder``, or the file alone when that folder is
    the home folder, one above it, or a disk's root, none of which is one component."""
    try:
        real, home = folder.resolve(), Path.home().resolve()
    except (OSError, RuntimeError):
        return None, "not scanned: its folder cannot be resolved", False
    if real != real.parent and real != home and real not in home.parents:
        return str(folder), "", False
    return (str(path), "", False) if path.is_file() else (None, _WIDE_FOLDER_NOTE, False)


def _resolve(token: str, config_dir: Path) -> Path | None:
    try:
        p = Path(os.path.expanduser(token))
    except (ValueError, OSError):
        return None
    return p if p.is_absolute() else (config_dir / p)


def _path_like(tok: str) -> bool:
    return any(sep in tok for sep in ("/", "\\")) or tok.endswith((".js", ".py", ".ts", ".mjs"))


def _first_local_path(args: list[str], config_dir: Path) -> Path | None:
    for tok in args:
        if tok.startswith("-") or tok in _SKIP_ARG_TOKENS:
            continue
        if _path_like(tok):
            p = _resolve(tok, config_dir)
            if p is not None and (path_is_dir(p) or path_is_file(p)):
                return p
    return None


# --- Inline secrets ------------------------------------------------------------------------------

# `Authorization: Bearer <token>` and its kin: the token is the secret.
_AUTH_VALUE = re.compile(r"^\s*(?:bearer|basic|token|apikey)\s+(\S{8,})\s*$", re.IGNORECASE)
_SAFE_NAME = re.compile(r"[^A-Za-z0-9_.-]")


def _secret_lines(server: dict) -> list[str]:
    """The entry's values as ``NAME="value"`` lines, the shape the secrets scanner reads: env
    values, headers (a bearer token as ``authorization_token``), URL query values and arguments."""
    lines: list[str] = []

    def add(name: object, value: object) -> None:
        if isinstance(value, (str, int)) and str(value):
            text = str(value).replace("\n", " ").replace('"', " ")
            lines.append(f'{_SAFE_NAME.sub("_", str(name))[:80]}="{text[:2000]}"')

    for key in ("env", "headers", "requestInit"):
        values = server.get(key)
        if key == "requestInit" and isinstance(values, dict):
            values = values.get("headers")
        if isinstance(values, dict):
            for name, value in values.items():
                auth = _AUTH_VALUE.match(str(value)) if isinstance(value, str) else None
                add(f"{name}_token" if auth else name, auth.group(1) if auth else value)
    for key in ("url", "httpUrl", "serverUrl"):
        url = server.get(key)
        if isinstance(url, str):
            try:
                pairs = parse_qsl(urlsplit(url).query)
            except ValueError:
                pairs = []
            for name, value in pairs:
                add(name, value)
    args = server.get("args")
    if isinstance(args, list):
        for i, arg in enumerate(args):
            if isinstance(arg, str) and "=" in arg and arg.startswith("-"):
                name, _, value = arg.lstrip("-").partition("=")
                add(name, value)
            else:
                previous = args[i - 1] if i else ""
                add(str(previous).lstrip("-") if isinstance(previous, str) and str(
                    previous).startswith("-") else "arg", arg)
    return lines


def _inline_secrets(server: object, config: Path) -> list[str]:
    """The secrets scanner's redacted evidence for what the entry holds inline."""
    if not isinstance(server, dict):
        return []
    lines = _secret_lines(server)
    if not lines:
        return []
    from skilltotal.file_index import FileIndex, IndexedFile
    from skilltotal.scanners.secrets import SecretsScanner

    text = "\n".join(lines) + "\n"
    entry = IndexedFile(path=config, relpath="mcp-server-entry.conf", text=text,
                        _line_starts=FileIndex._compute_line_starts(text))
    result = SecretsScanner().scan(FileIndex(root=config.parent, files=[entry], stats={}))
    return [ev.snippet.strip() for finding in result.findings for ev in finding.evidence]


# --- Reading configs -----------------------------------------------------------------------------


def _load(path: Path) -> object:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError):
        return None
    try:
        return jsonc.loads(text)
    except ValueError:
        return None


def _servers_at(data: object, key: str) -> dict | None:
    """``data[key]`` (``mcp.servers`` goes one level deeper) when it is a mapping."""
    for part in key.split("."):
        if not isinstance(data, dict):
            return None
        data = data.get(part)
    return data if isinstance(data, dict) else None


def _remote_host(server: dict) -> str:
    url = server.get("url") or server.get("httpUrl") or server.get("serverUrl")
    try:
        return urlsplit(url).hostname or "" if isinstance(url, str) else ""
    except ValueError:
        return ""


def _servers(host: str, servers: dict, config: Path, *, label: str = "",
             plugin_root: Path | None = None, own: bool = False) -> list[DiscoveredComponent]:
    out: list[DiscoveredComponent] = []
    for name, server in servers.items():
        source, note, risky = _derive(server, config.parent, plugin_root, own=own)
        out.append(DiscoveredComponent(
            host=host, name=str(name), kind="mcp_server", source=source,
            scannable=source is not None, note=note, config=label or str(config), risky=risky,
            secrets=_inline_secrets(server, config),
            remote=source is None and note == REMOTE_NOTE,
            this_tool=source is None and note == THIS_TOOL_NOTE,
            remote_host=_remote_host(server) if note == REMOTE_NOTE else "",
        ))
    return out


def _parse_config(location: _Location) -> list[DiscoveredComponent]:
    data = _load(location.path)
    found: list[DiscoveredComponent] = []
    for key in location.keys:
        servers = _servers_at(data, key)
        if servers is not None:
            found.extend(_servers(location.host, servers, location.path, own=location.own))
            break
    return found


def _parse_claude_json(path: Path) -> list[DiscoveredComponent]:
    """``~/.claude.json``: user-scope servers at the top, local-scope ones per project."""
    data = _load(path)
    if not isinstance(data, dict):
        return []
    found: list[DiscoveredComponent] = []
    servers = _servers_at(data, "mcpServers")
    if servers is not None:
        found.extend(_servers("Claude Code", servers, path, own=True))
    projects = data.get("projects")
    if isinstance(projects, dict):
        for where, settings in projects.items():
            local = _servers_at(settings, "mcpServers")
            if local:
                found.extend(_servers(f"Claude Code (local: {where})", local, path,
                                      label=f"{path} (projects.{where})", own=True))
    return found


# --- Claude Code plugins -------------------------------------------------------------------------


def _installed_plugins(plugins: Path) -> list[tuple[str, Path]] | None:
    """(name, folder) of every installed plugin from Claude Code's install list, or None when
    there is no readable list."""
    data = _load(plugins / "installed_plugins.json")
    entries = data.get("plugins") if isinstance(data, dict) else None
    if not isinstance(entries, dict):
        return None
    found: list[tuple[str, Path]] = []
    for name, installs in entries.items():
        for install in installs if isinstance(installs, list) else [installs]:
            where = install.get("installPath") if isinstance(install, dict) else None
            if isinstance(where, str) and where and path_is_dir(Path(where)):
                found.append((str(name), Path(where)))
    return found


def _cached_plugins(plugins: Path) -> list[tuple[str, Path]]:
    """Without the install list: every plugin version in the cache that is not marked orphaned
    (``cache/<marketplace>/<plugin>/<version>/``)."""
    found: list[tuple[str, Path]] = []
    cache = plugins / "cache"
    if not cache.is_dir():
        return found
    for market in sorted(p for p in cache.iterdir() if p.is_dir()):
        for plugin in sorted(p for p in market.iterdir() if p.is_dir()):
            for version in sorted(p for p in plugin.iterdir() if p.is_dir()):
                if (version / ".claude-plugin" / "plugin.json").is_file() and not (
                        version / ".orphaned_at").exists():
                    found.append((f"{plugin.name}@{market.name}", version))
    return found


def _plugin_servers(name: str, root: Path) -> list[DiscoveredComponent]:
    """The MCP servers a plugin starts: its ``.mcp.json`` and its manifest's ``mcpServers``."""
    host = f"Claude Code plugin {name}"
    found: list[DiscoveredComponent] = []
    configs: list[tuple[Path, object]] = []
    mcp_json = root / ".mcp.json"
    if mcp_json.is_file():
        configs.append((mcp_json, _load(mcp_json)))
    manifest = root / ".claude-plugin" / "plugin.json"
    declared = _servers_at(_load(manifest), "mcpServers") if manifest.is_file() else None
    if declared is not None:
        configs.append((manifest, {"mcpServers": declared}))
    elif manifest.is_file():
        data = _load(manifest)
        named = data.get("mcpServers") if isinstance(data, dict) else None
        named = named.replace("${CLAUDE_PLUGIN_ROOT}", ".") if isinstance(named, str) else ""
        if inside_by_name(root, root, named):  # a path to a servers file, relative to the plugin
            path = (root / named).resolve()
            if path_is_file(path) and path.is_relative_to(root.resolve()):
                configs.append((path, _load(path)))
    for path, data in configs:
        servers = _servers_at(data, "mcpServers")
        if servers is None and isinstance(data, dict) and all(
                isinstance(v, dict) for v in data.values()):
            servers = data  # a bare mapping of names to servers
        if servers:
            found.extend(_servers(host, servers, path, plugin_root=root))
    return found


def _plugins(claude_dir: Path) -> list[DiscoveredComponent]:
    plugins = claude_dir / "plugins"
    installed = _installed_plugins(plugins)
    if installed is None:
        installed = _cached_plugins(plugins)
    found: list[DiscoveredComponent] = []
    for name, root in installed:
        found.append(DiscoveredComponent(
            host="Claude Code plugins", name=name, kind="plugin", source=str(root),
            scannable=True, config=str(plugins),
            note="its hooks, skills, commands and MCP server code are scanned together",
        ))
        found.extend(_plugin_servers(name, root))
    return found


# --- Editor extensions ---------------------------------------------------------------------------

# Where VS Code and the editors built on it keep installed extensions. VS Code's
# environmentService.extensionsPath (checked in the 1.141 build) uses `--extensions-dir` if given,
# else the VSCODE_EXTENSIONS environment variable, else `$VSCODE_PORTABLE/extensions`, else
# `~/<dataFolderName>/extensions`, where dataFolderName comes from the editor's product.json:
# `.vscode` (VS Code 1.141), `.vscode-insiders`, `.vscode-oss` (VSCodium, the Code - OSS default),
# `.cursor` and `.windsurf`. A remote server keeps them under its serverDataFolderName
# (`.vscode-server` in VS Code 1.141, `.vscodium-server` in VSCodium's prepare_vscode.sh,
# `.cursor-server`). `--extensions-dir` lives only on an editor's command line and a portable
# install's folder only in its own process, so neither can be seen from here.
_EDITOR_EXTENSION_DIRS = (
    ("VS Code", ".vscode"),
    ("VS Code Insiders", ".vscode-insiders"),
    ("Cursor", ".cursor"),
    ("Windsurf", ".windsurf"),
    ("VSCodium", ".vscode-oss"),
    ("VS Code Server", ".vscode-server"),
    ("VSCodium Server", ".vscodium-server"),
    ("Cursor Server", ".cursor-server"),
)
EDITOR_EXTENSION = "editor_extension"


def _editor_extension_dirs(home: Path, env: Mapping[str, str]) -> list[tuple[str, Path]]:
    dirs = [(host, home / folder / "extensions") for host, folder in _EDITOR_EXTENSION_DIRS]
    if env.get("VSCODE_EXTENSIONS"):
        dirs.insert(0, ("VS Code (VSCODE_EXTENSIONS)", Path(env["VSCODE_EXTENSIONS"])))
    return dirs


def _obsolete(folder: Path) -> set[str]:
    """Extension folders the editor uninstalled or replaced and deletes on its next start: the keys
    of ``.obsolete`` (``{"publisher.name-1.2.3": true}``). The editor no longer loads them."""
    data = _load(folder / ".obsolete")
    return {str(key).lower() for key in data} if isinstance(data, dict) else set()


def _extension_name(manifest: Path, fallback: str) -> tuple[str, str]:
    """(``publisher.name@version``, version) from an extension's package.json; the folder name
    when the manifest has no name. The manifest is the extension author's to write, so hidden and
    bidi characters are shown as ``<U+XXXX>``."""
    from skilltotal.file_index import neutralize_hidden

    data = _load(manifest)

    def text(key: str) -> str:
        value = data.get(key) if isinstance(data, dict) else None
        return value.strip() if isinstance(value, str) else ""

    publisher, name, version = text("publisher"), text("name"), text("version")
    shown = f"{publisher}.{name}" if publisher and name else name or fallback
    if version:
        shown += f"@{version}"
    return neutralize_hidden(shown), neutralize_hidden(version)


def _editor_extensions(host: str, folder: Path) -> list[DiscoveredComponent]:
    """One entry per installed extension folder: a folder with a package.json of its own that is
    not pending deletion. ``extensions.json``, ``.obsolete`` and other files are not extensions."""
    from skilltotal.file_index import is_regular_file, neutralize_hidden

    obsolete = _obsolete(folder)
    try:
        children = sorted(folder.iterdir())
    except OSError:
        return []
    found: list[DiscoveredComponent] = []
    for child in children:
        # The editor skips dot folders (its own temporary ones) and what .obsolete names.
        if child.name.startswith(".") or child.name.lower() in obsolete or not child.is_dir():
            continue
        if _links_out_of(child, folder):
            # A link to a folder elsewhere would have the inventory read that folder, as with a
            # project's skills (security review, 2026-10-15). Listed, not scanned.
            found.append(DiscoveredComponent(
                host=host, name=neutralize_hidden(child.name), kind=EDITOR_EXTENSION, source=None,
                scannable=False, config=str(folder),
                note="links to a folder outside the extensions folder; not scanned",
            ))
            continue
        manifest = child / "package.json"
        if not is_regular_file(manifest):
            continue  # the editor loads no extension without a manifest
        name, version = _extension_name(manifest, neutralize_hidden(child.name))
        found.append(DiscoveredComponent(
            host=host, name=name, kind=EDITOR_EXTENSION, source=str(child), scannable=True,
            config=str(folder), version=version,
        ))
    return found


def discover(
    home: Path | None = None,
    project: Path | None = None,
    extra_configs: list[Path] | None = None,
    environ: Mapping[str, str] | None = None,
    managed_configs: list[Path] | None = None,
) -> list[DiscoveredComponent]:
    """Find installed MCP servers, plugins, skills and editor extensions. Parameters override
    defaults for testing.

    ``environ`` supplies APPDATA, CLAUDE_CONFIG_DIR and VSCODE_EXTENSIONS. It defaults to the
    process environment only when ``home`` is not given either: a home passed in (a test's fake
    one) means every location comes from it, never from the machine running the code. For the
    same reason the system-wide ``managed-mcp.json`` paths are read only when ``home`` is not
    given; ``managed_configs`` names them explicitly.
    """
    env: Mapping[str, str] = environ if environ is not None else (
        os.environ if home is None else {})
    if managed_configs is None:
        managed_configs = _managed_mcp_files(env) if home is None else []
    home = home or Path.home()
    found: list[DiscoveredComponent] = []
    seen_cfg: set[Path] = set()

    for path in _claude_json_files(home, env):
        if path not in seen_cfg and path.is_file():
            seen_cfg.add(path)
            found.extend(_parse_claude_json(path))
    candidates = [_Location("Claude Code (managed)", p) for p in managed_configs]
    candidates += _config_locations(home, project, env)
    candidates += [_Location("config", p) for p in (extra_configs or [])]
    for location in candidates:
        if location.path in seen_cfg or not location.path.is_file():
            continue
        seen_cfg.add(location.path)
        found.extend(_parse_config(location))

    found.extend(_plugins(_claude_dir(home, env)))

    budget = _SyncBudget()
    for host, sdir in _skill_dirs(home, project, env):
        if not sdir.is_dir():
            continue
        for child in sorted(sdir.iterdir()):
            if child.is_dir() and project is not None and sdir.is_relative_to(project) \
                    and _links_out_of(child, project):
                # A project's skills folder is the repository's to fill: a link in it to a folder
                # outside the project would have the inventory read that folder (security review,
                # 2026-10-15). Listed, not scanned.
                found.append(DiscoveredComponent(
                    host=host, name=child.name, kind="skill", source=None, scannable=False,
                    note="links to a folder outside the project; not scanned", config=str(sdir),
                ))
                continue
            if child.is_dir():
                found.extend(
                    DiscoveredComponent(
                        host=host, name=name, kind="skill",
                        source=str(skill), scannable=True, note=note, config=str(sdir),
                    )
                    for name, skill, note in _skills_in(child, budget)
                )

    # Editor extensions update themselves from a marketplace without any install command a hook
    # could see, so a scheduled inventory is where a trojanized update shows up.
    seen_ext: set[Path] = set()
    for host, folder in _editor_extension_dirs(home, env):
        try:
            key = folder.resolve()
        except OSError:
            continue
        if key in seen_ext or not folder.is_dir():
            continue
        seen_ext.add(key)
        found.extend(_editor_extensions(host, folder))
    return found
