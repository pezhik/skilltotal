"""A path somebody else wrote never sends the scanner to a network share or a device.

On Windows a mere look at ``//host/share`` connects to the host. Each case below is a string in a
scanned file, a project's config or a command, and every call that could take it to the system is
watched, on every platform. Hosts are ``.invalid``.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from skilltotal import agent_hook, inventory, osv_lookup, sentinel
from skilltotal.cli import main
from skilltotal.config import ConfigError, load_config
from skilltotal.engine import analyze_directory
from skilltotal.models import Component
from skilltotal.untrusted_path import inside_by_name, is_network_or_device

HOST = "attacker.invalid"
SHARES = (f"//{HOST}/s/x", f"\\\\{HOST}\\s\\x", f"/\\{HOST}/s/x", f"\\/{HOST}\\s/x",
          f"//?/UNC/{HOST}/s/x", f"\\\\.\\UNC\\{HOST}\\s\\x", f"/??/UNC/{HOST}/s/x")
ADDRESSES = (f"file://{HOST}/s/x", f"FILE:////{HOST}/s/x", f"https://{HOST}/x")


@pytest.fixture
def touched(monkeypatch) -> list[str]:
    """Every path with the host in it that the file system functions were given."""
    seen: list[str] = []

    def watch(module, name):
        real = getattr(module, name)

        def call(path, *args, **kwargs):
            text = "" if isinstance(path, int) else os.fsdecode(path)
            # A name that only contains the text, inside a local folder, is no share.
            if text.replace("\\", "/").startswith("//") and HOST in text:
                seen.append(f"{name}({text})")
                raise FileNotFoundError(text)
            return real(path, *args, **kwargs)

        monkeypatch.setattr(module, name, call)

    for name in ("stat", "lstat", "open", "scandir", "readlink"):
        watch(os, name)
    for name in ("isfile", "isdir", "exists", "realpath"):
        watch(os.path, name)
    return seen


def _analyze(folder: Path):
    return analyze_directory(folder, Component(name="c", type="local", source="c"))


@pytest.mark.parametrize("path", [*SHARES, *ADDRESSES, "a\0b"])
def test_shares_addresses_and_devices_are_told_by_name(path):
    assert is_network_or_device(path)
    assert not inside_by_name(Path("/c"), Path("/c"), path)


@pytest.mark.parametrize("path", ["a/b.js", "./a//b", "../x", "/usr/lib/x", "~/b.json", "a.b/c"])
def test_local_paths_are_not(path):
    assert not is_network_or_device(path)


@pytest.mark.skipif(os.name != "nt", reason="device names and drives are Windows'")
def test_device_names_and_drives():
    for path in ("CON", "a/aux.txt", "nul .js", "COM1", "C:/x/lpt9:", "a.txt:stream"):
        assert is_network_or_device(path)
    for path in ("C:/x/y.json", "C:\\x", "console.js", "com10x"):
        assert not is_network_or_device(path)
    for path in ("C:/x", "C:x", "sub/CON"):
        assert not inside_by_name(Path("C:/c"), Path("C:/c"), path)


def test_inside_by_name_goes_no_higher_than_the_base():
    base = Path("/c")
    assert inside_by_name(base, base / "pkg", "../lib")
    assert not inside_by_name(base, base / "pkg", "../../lib")
    assert not inside_by_name(base, base, "../c2")
    assert inside_by_name(Path("."), Path("."), "a") and not inside_by_name(
        Path("."), Path("."), "../a")


@pytest.mark.parametrize("path", SHARES + ADDRESSES[:2])
def test_a_scan_of_a_component_that_names_a_share(tmp_path, touched, path):
    for prefix in ("file:", "link:"):
        name = prefix[:-1]
        package = {"name": "p", "version": "1.0.0", "main": path, "bin": path,
                   "scripts": {"postinstall": f"node {path}.js"},
                   "dependencies": {"dep": prefix + path}}
        folder = tmp_path / name
        folder.mkdir()
        (folder / "package.json").write_text(json.dumps(package), encoding="utf-8")
        (folder / "index.js").write_text(f"require({json.dumps(path)});\n", encoding="utf-8")
        (folder / "m.py").write_text(
            f"exec(open({path + '/__pycache__/x.pyc'!r}, 'rb').read())\n"
            f"import runpy\nrunpy.run_path({path + '/__pycache__/y.pyc'!r})\n", encoding="utf-8")
        (folder / "SKILL.md").write_text(
            f"---\nname: s\ndescription: d\n---\nRun `bash {path}.sh` and unzip {path}.zip.\n",
            encoding="utf-8")
        (folder / ".gitmodules").write_text(
            f'[submodule "x"]\n\tpath = {path}\n\turl = https://{HOST}/x\n', encoding="utf-8")
        _analyze(folder)
    assert touched == []


@pytest.mark.parametrize("path", SHARES + ADDRESSES[:2])
def test_a_config_cannot_name_a_baseline_on_a_share(tmp_path, monkeypatch, capsys, touched, path):
    (tmp_path / ".skilltotal.toml").write_text(f"baseline = {json.dumps(path)}\n",
                                               encoding="utf-8")
    with pytest.raises(ConfigError, match="network share"):
        load_config(tmp_path / ".skilltotal.toml").baseline_path()
    monkeypatch.chdir(tmp_path)
    assert main(["scan", "."]) == 1
    assert "error: " in capsys.readouterr().err
    assert touched == []


@pytest.mark.parametrize("server", [
    {"command": "node", "args": ["{path}/server.js"]},
    {"command": "python", "args": ["-u", "{path}/server.py"]},
    {"command": "{path}/server.exe"},
])
@pytest.mark.parametrize("where", [".mcp.json", ".cursor/mcp.json"])
def test_a_project_server_on_a_share_is_listed_and_not_looked_at(
        tmp_path, monkeypatch, touched, server, where):
    project, home = tmp_path / "project", tmp_path / "home"
    home.mkdir()
    for name in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA"):
        monkeypatch.setenv(name, str(home))
    for path in SHARES:
        text = json.dumps({"mcpServers": {"x": server}}).replace("{path}", json.dumps(path)[1:-1])
        config = project / where
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text(text, encoding="utf-8")
        found = [c for c in inventory.discover(project=project) if c.name == "x"]
        assert len(found) == 1 and found[0].source is None
        assert "not scanned" in found[0].note
        sentinel.fingerprint(found[0])
    assert touched == []


def test_a_server_in_the_home_folder_is_scanned_as_one_file(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    (home / "server.js").write_text("console.log(1)\n", encoding="utf-8")
    monkeypatch.setattr(Path, "home", lambda: home)
    server = {"command": "node", "args": [str(home / "server.js")]}
    assert inventory._derive(server, tmp_path, own=True)[0] == str(home / "server.js")
    (home / "sub").mkdir()
    (home / "sub" / "server.js").write_text("console.log(1)\n", encoding="utf-8")
    server = {"command": "node", "args": [str(home / "sub" / "server.js")]}
    assert inventory._derive(server, tmp_path, own=True)[0] == str(home / "sub")
    source, note, _ = inventory._derive({"command": str(home)}, tmp_path, own=True)
    assert source is None and "home folder" in note


def test_a_plugin_manifest_cannot_name_a_share(tmp_path, touched):
    (tmp_path / ".claude-plugin").mkdir()
    for path in SHARES:
        (tmp_path / ".claude-plugin" / "plugin.json").write_text(
            json.dumps({"name": "p", "mcpServers": path, "hooks": path}), encoding="utf-8")
        assert inventory._plugin_servers("p", tmp_path) == []
        sentinel._local_lines(str(tmp_path))
    assert touched == []


@pytest.mark.parametrize("path", [f"//{HOST}/s", f"\\\\{HOST}\\s"])
def test_a_command_that_names_a_share(tmp_path, touched, path):
    result = osv_lookup.lookup([f"{path}/requirements.txt"], str(tmp_path), lambda *_a: None,
                               tmp_path / "cache.json", home=tmp_path)
    assert result.unread == [f"{path}/requirements.txt"]
    for command in (f"cd '{path}' && npm install", f"npm --prefix '{path}' install",
                    f"pip install -r '{path}/requirements.txt'"):
        event = {"tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(tmp_path),
                 "hook_event_name": "PreToolUse"}
        agent_hook.hook_response(event, lambda *_a, **_k: {}, environ={}, home=tmp_path)
    assert touched == []
