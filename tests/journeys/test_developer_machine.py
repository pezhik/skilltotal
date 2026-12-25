"""A developer protects their own machine: checks a component before installing it, audits what
their agents already run, and registers the install hook with the agents found there.

The home folder is made up for each journey (HOME, USERPROFILE, APPDATA), so the commands read and
write a stranger's machine, never this one: `inventory`, `guard --installed` and `hook install` all
start from the home folder, and the unit tests reach them only through functions.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from tests.journeys.conftest import FIXTURES


@pytest.fixture
def machine(tmp_path, skilltotal):
    """A made-up home with Cursor and Gemini CLI on it. ``machine.run(*args)`` is the CLI there;
    ``machine.server(name, fixture)`` adds a local MCP server to Cursor's config."""
    home = tmp_path / "home"
    project = tmp_path / "project"
    (home / ".cursor").mkdir(parents=True)
    (home / ".gemini").mkdir()
    (home / ".gemini" / "settings.json").write_text(json.dumps({"theme": "dark"}), encoding="utf-8")
    project.mkdir()
    env = {
        "HOME": str(home), "USERPROFILE": str(home),
        "APPDATA": str(home / "AppData" / "Roaming"),
        "LOCALAPPDATA": str(home / "AppData" / "Local"),
        "ProgramFiles": str(tmp_path / "program-files"),  # no organization-wide config either
        "CLAUDE_CONFIG_DIR": str(home / ".claude"),
        "COPILOT_HOME": "", "VSCODE_EXTENSIONS": "",
    }

    class Machine:
        def __init__(self) -> None:
            self.home, self.project, self.servers = home, project, {}

        def run(self, *args: str, stdin: str | None = None, **more: str):
            return skilltotal(*args, cwd=project, stdin=stdin, **{**env, **more})

        def server(self, name: str, fixture: str) -> Path:
            folder = tmp_path / "servers" / name
            shutil.copytree(FIXTURES / fixture, folder)
            (folder / "server.js").write_text("module.exports = {}\n", encoding="utf-8")
            self.servers[name] = {"command": "node", "args": [str(folder / "server.js")]}
            self.write_servers()
            return folder

        def remote(self, name: str) -> None:
            self.servers[name] = {"url": "https://mcp.example.invalid/mcp"}
            self.write_servers()

        def write_servers(self) -> None:
            (home / ".cursor" / "mcp.json").write_text(
                json.dumps({"mcpServers": self.servers}), encoding="utf-8")

    return Machine()


def test_guard_blocks_a_risky_component_before_install_and_passes_a_clean_one(skilltotal,
                                                                             fixture_copy):
    risky = skilltotal("guard", str(fixture_copy("malicious_npm_pkg")))
    assert risky.code == 2
    assert "Decision  : BLOCK" in risky.out
    assert "is at/above the 'high' block level" in risky.out  # the reason, not only the word
    clean = skilltotal("guard", str(fixture_copy("clean_pkg")))
    assert clean.code == 0 and "Decision  : ALLOW" in clean.out


def test_guard_json_carries_the_decision_a_script_reads(skilltotal, fixture_copy):
    run = skilltotal("guard", str(fixture_copy("malicious_npm_pkg")), "--json")
    answer = json.loads(run.out)
    assert run.code == 2
    assert answer["decision"] == "block" and answer["reasons"]
    assert answer["block_on"] == "high" and answer["risk_level"] == "critical"


def test_guard_at_the_malicious_level_lets_high_risk_through_and_says_what_it_saw(skilltotal,
                                                                                 risky_copy):
    run = skilltotal("guard", str(risky_copy()), "--block-on", "malicious")
    assert run.code == 0
    assert "Decision  : ALLOW" in run.out and "HIGH" in run.out


def test_guard_at_the_malicious_level_blocks_a_package_that_sends_keys(skilltotal, fixture_copy):
    run = skilltotal("guard", str(fixture_copy("malicious_npm_pkg")), "--block-on", "malicious")
    assert run.code == 2 and "Decision  : BLOCK" in run.out


def test_inventory_lists_what_the_agents_run_and_names_the_one_to_look_at(machine):
    machine.server("helper", "malicious_npm_pkg")
    machine.server("tidy", "clean_pkg")
    machine.remote("hosted")

    listed = machine.run("inventory", "--no-extensions")
    assert listed.code == 0  # an audit reports; `guard --installed` is the gate
    assert "SkillTotal inventory (3 component(s))" in listed.out
    assert "1 component(s) need attention" in listed.out
    assert "helper: risk" in listed.out
    assert "remote server (not scannable)" in listed.out

    items = {item["name"]: item for item in json.loads(
        machine.run("inventory", "--no-extensions", "--json").out)}
    assert set(items) == {"helper", "tidy", "hosted"}
    assert items["helper"]["guard"] == "block" and items["helper"]["risk_level"] == "critical"
    assert items["tidy"]["guard"] == "allow"
    assert items["hosted"]["remote"] and "guard" not in items["hosted"]
    assert all(item["host"] == "Cursor" for item in items.values())


def test_inventory_without_a_scan_only_lists_and_the_sbom_names_every_component(machine):
    machine.server("helper", "malicious_npm_pkg")
    machine.server("tidy", "clean_pkg")

    quick = machine.run("inventory", "--no-extensions", "--no-scan", "--json")
    assert quick.code == 0
    assert all("risk_level" not in item for item in json.loads(quick.out))

    bom = json.loads(machine.run("inventory", "--no-extensions", "--sbom").out)
    assert bom["bomFormat"] == "CycloneDX"
    properties = {c["name"]: {p["name"]: p["value"] for p in c["properties"]}
                  for c in bom["components"]}
    assert properties["helper"]["skilltotal:risk_level"] == "critical"
    assert properties["tidy"]["skilltotal:risk_level"] == "low"


def test_an_empty_machine_is_not_a_clean_machine(machine):
    listed = machine.run("inventory", "--no-extensions")
    assert listed.code == 0 and "No installed AI components" in listed.out
    gate = machine.run("guard", "--installed", "--no-extensions")
    assert gate.code == 1  # nothing was checked: not a pass
    assert machine.run("guard", "--installed", "--no-extensions", "--allow-unchecked").code == 0


def test_guard_installed_fails_on_a_risky_server_and_on_one_it_could_not_check(machine):
    machine.server("tidy", "clean_pkg")
    assert machine.run("guard", "--installed", "--no-extensions").code == 0

    machine.remote("hosted")
    unchecked = machine.run("guard", "--installed", "--no-extensions")
    assert unchecked.code == 1
    assert "1 of 2 component(s) could not be checked" in unchecked.out
    assert machine.run("guard", "--installed", "--no-extensions", "--allow-unchecked").code == 0

    machine.server("helper", "malicious_npm_pkg")
    blocked = machine.run("guard", "--installed", "--no-extensions", "--allow-unchecked")
    assert blocked.code == 2  # allowing the unchecked never allows the blocked
    assert "[BLOCK] helper (Cursor, mcp_server)" in blocked.out
    assert "BLOCK: 1 component(s) failed the guard: helper" in blocked.out


def _hook_commands(value: object) -> list[str]:
    if isinstance(value, dict):
        own = [value["command"]] if isinstance(value.get("command"), str) else []
        return own + [c for item in value.values() for c in _hook_commands(item)]
    if isinstance(value, list):
        return [c for item in value for c in _hook_commands(item)]
    return []


def test_hook_install_shows_the_change_first_and_writes_nothing(machine):
    before = (machine.home / ".gemini" / "settings.json").read_text(encoding="utf-8")
    dry = machine.run("hook", "install", "--dry-run")
    assert dry.code == 0
    assert "Cursor: would be installed" in dry.out and "Gemini CLI: would be installed" in dry.out
    assert '+    "beforeShellExecution": [' in dry.out  # the diff itself
    assert not (machine.home / ".cursor" / "hooks.json").exists()
    assert (machine.home / ".gemini" / "settings.json").read_text(encoding="utf-8") == before
    status = {row["agent"]: row for row in json.loads(machine.run("hook", "status", "--json").out)}
    assert status["cursor"]["found"] and not status["cursor"]["protected"]


def test_hook_install_protects_the_agents_found_keeps_their_settings_and_comes_off_clean(machine):
    first = machine.run("hook", "install")
    assert first.code == 0
    assert "Cursor: installed" in first.out and "Gemini CLI: installed" in first.out
    assert "claude plugin install skilltotal@skilltotal" in first.out  # Claude Code: the plugin
    assert "Windsurf" not in first.out  # not on this machine: nothing made up for it

    cursor = json.loads((machine.home / ".cursor" / "hooks.json").read_text(encoding="utf-8"))
    gemini = json.loads((machine.home / ".gemini" / "settings.json").read_text(encoding="utf-8"))
    assert gemini["theme"] == "dark"  # the person's own setting stays
    assert all(c.endswith("hook cursor") for c in _hook_commands(cursor)) and _hook_commands(cursor)
    assert [c for c in _hook_commands(gemini) if c.endswith("hook gemini")]

    status = {row["agent"]: row for row in json.loads(machine.run("hook", "status", "--json").out)}
    assert status["cursor"]["protected"] and status["gemini"]["protected"]
    assert not status["windsurf"]["found"] and not status["cursor"]["problem"]

    again = machine.run("hook", "install")
    assert "Cursor: unchanged" in again.out and "Gemini CLI: unchanged" in again.out
    hooks_file = machine.home / ".cursor" / "hooks.json"
    assert json.loads(hooks_file.read_text(encoding="utf-8")) == cursor

    removed = machine.run("hook", "uninstall")
    assert removed.code == 0 and "Cursor: removed" in removed.out
    left = json.loads((machine.home / ".gemini" / "settings.json").read_text(encoding="utf-8"))
    assert left["theme"] == "dark" and not _hook_commands(left)
    status = {row["agent"]: row for row in json.loads(machine.run("hook", "status", "--json").out)}
    assert not status["cursor"]["protected"] and not status["gemini"]["protected"]


def test_the_command_hook_install_registers_is_one_the_cli_answers(machine):
    """What the config now runs is `skilltotal hook <agent>`. Fed the agent's own event, it must
    answer in that agent's reply format: an install it cannot check is said, never passed in
    silence, and in CI an install it cannot check is refused."""
    machine.run("hook", "install")
    cursor = json.loads((machine.home / ".cursor" / "hooks.json").read_text(encoding="utf-8"))
    (registered,) = set(_hook_commands(cursor))
    assert registered.split()[-2:] == ["hook", "cursor"]

    def cursor_event(command: str) -> str:
        return json.dumps({"hook_event_name": "beforeShellExecution", "cursor_version": "2.0",
                           "command": command, "cwd": str(machine.project),
                           "workspace_roots": [str(machine.project)]})

    def gemini_event(command: str) -> str:
        return json.dumps({"hook_event_name": "BeforeTool", "tool_name": "run_shell_command",
                           "tool_input": {"command": command}, "cwd": str(machine.project)})

    local = "npm install ./vendored"
    said = json.loads(machine.run("hook", "cursor", stdin=cursor_event(local)).out)
    assert said["permission"] == "ask"  # Cursor's form of "no approval from here"
    assert "did not check this install" in said["user_message"]
    said = json.loads(machine.run("hook", "gemini", stdin=gemini_event(local)).out)
    assert "did not check this install" in said["systemMessage"] and "decision" not in said

    refused = json.loads(machine.run("hook", "cursor", stdin=cursor_event("npm ci"), CI="true").out)
    assert refused["permission"] == "deny"
    assert "SKILLTOTAL_ALLOW_UNCHECKED=lockfile" in refused["user_message"]
    refused = json.loads(machine.run("hook", "gemini", stdin=gemini_event("npm ci"), CI="true").out)
    assert refused["decision"] == "deny" and refused["reason"]

    # A command that installs nothing is none of the hook's business: no opinion, in each form.
    quiet = machine.run("hook", "gemini", stdin=gemini_event("git status"))
    assert quiet.code == 0 and quiet.out.strip() in ("", "{}")
