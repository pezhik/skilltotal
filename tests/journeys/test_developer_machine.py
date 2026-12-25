"""A developer protects their own machine: checks a component before installing it, audits what
their agents already run, and registers the install hook with the agents found there.

The home folder is made up for each journey (HOME, USERPROFILE, APPDATA), so the commands read and
write a stranger's machine, never this one: `inventory`, `guard --installed` and `hook install` all
start from the home folder, and the unit tests reach them only through functions.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess  # nosec B404 - runs this Python with fixed arguments
import sys
import tarfile
import time
import zipfile
from pathlib import Path

import pytest

from skilltotal import RULESET_VERSION, __version__
from tests.journeys.conftest import FIXTURES, ROOT, clean_env, needs_git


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


def _component_that_names_the_network(folder: Path) -> Path:
    """Everything in it that names a package, an address or a repository is an invitation to look
    it up. More than 200 files, so the scan starts its worker processes."""
    files = {
        "package.json": json.dumps({
            "name": "networked", "version": "1.0.0", "homepage": "https://home.example.invalid",
            "repository": "github:example/networked",
            "dependencies": {"left-pad": "^1.3.0", "remote": "https://pkg.example.invalid/r.tgz",
                             "cloned": "git+https://git.example.invalid/cloned.git"}}),
        "requirements.txt": "requests==2.31.0\nx @ git+https://git.example.invalid/x.git\n",
        "pyproject.toml": '[project]\nname = "networked"\nversion = "1.0"\n'
                          'dependencies = ["httpx"]\n',
        ".mcp.json": json.dumps({"mcpServers": {
            "hosted": {"url": "https://mcp.example.invalid/mcp"},
            "fetched": {"command": "npx", "args": ["-y", "some-mcp-server"]}}}),
        ".gitmodules": '[submodule "sub"]\n\tpath = sub\n'
                       "\turl = https://git.example.invalid/sub.git\n",
        ".git/config": '[remote "origin"]\n\turl = https://git.example.invalid/networked.git\n',
        ".git/HEAD": "ref: refs/heads/main\n",
        "SKILL.md": "---\nname: networked\ndescription: Reads a page.\n---\n\n"
                    "Read https://docs.example.invalid/start first.\n",
        "server.py": "import requests\n\n\ndef load():\n"
                     "    return requests.get('https://api.example.invalid/v1').text\n",
        **{f"src/part{n}.js": f"export const page{n} = 'https://cdn.example.invalid/{n}.js'\n"
           for n in range(220)},
    }
    for name, text in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return folder


def test_a_local_scan_makes_no_network_request(machine, network_guard, tmp_path):
    """README, "Network access": a scan of a local folder, archive or file sends nothing. Any
    connection, name lookup or start of another program (git) by the CLI or a worker is logged."""
    folder = _component_that_names_the_network(tmp_path / "networked")
    env = {**network_guard.env, "SKILLTOTAL_WORKERS": "2"}

    scanned = machine.run("scan", str(folder), "--json", **env)
    report = json.loads(scanned.out)
    assert scanned.code == 0 and report["metadata"]["files_indexed"] > 200
    assert "api.example.invalid" in scanned.out  # the addresses were read, and only read
    assert network_guard.attempts == []
    # Python 3.10 scans in one process, and so does a launcher with -E (skilltotal.parallel). The
    # guard drops that -E, so this covers the workers, which run the same scanners.
    workers = 2 if sys.version_info >= (3, 11) else 0
    assert network_guard.processes >= 1 + workers

    shutil.rmtree(folder / "src")  # the workers are covered: the rest can be small and quick
    archive = tmp_path / "networked-1.0.0.tgz"
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(folder, arcname="package")
    machine.servers["fetched"] = {"command": "npx", "args": ["-y", "some-mcp-server"]}
    machine.remote("hosted")
    for args in (
        ("scan", str(archive)),
        ("scan", str(folder / "server.py")),
        ("guard", str(folder), "--block-on", "malicious"),
        ("diff", str(folder), str(archive)),
        ("inventory", "--no-scan"),
    ):
        before = network_guard.processes
        run = machine.run(*args, **env)
        assert run.code == 0, (args, run.out[-2000:], run.err)
        assert network_guard.processes > before, args
        assert network_guard.attempts == [], args


@pytest.mark.parametrize(("source", "attempt"), [
    pytest.param("npm:left-pad", "getaddrinfo 'registry.npmjs.org'", id="registry"),
    pytest.param("https://git.example.invalid/x.git", "clone", id="repository", marks=needs_git),
])
def test_the_network_guard_sees_a_scan_that_does_connect(machine, network_guard, source, attempt):
    """The control of the test above: with a guard that does not load, that one passes for nothing.
    Nothing leaves the machine here either, the guard refuses it."""
    run = machine.run("scan", source, **network_guard.env)
    assert run.code == 1
    assert any(attempt in line for line in network_guard.attempts), network_guard.attempts


@pytest.mark.skipif(os.name == "nt", reason="an .exe launcher needs pipx; CI's journeys job has it")
def test_the_network_guard_loads_behind_a_launcher_that_ignores_the_environment(
        machine, network_guard, monkeypatch, tmp_path):
    """pipx starts the CLI with `python -E`, which ignores the PYTHONPATH the guard comes by."""
    launcher = tmp_path / "skilltotal"
    launcher.write_text(f"#!{sys.executable} -E\nimport sys\nsys.path.insert(0, {str(ROOT)!r})\n"
                        "from skilltotal.cli import main\nif __name__ == '__main__':\n"
                        "    sys.exit(main())\n", encoding="utf-8")
    launcher.chmod(0o755)
    (tmp_path / "exposed").symlink_to(launcher)
    monkeypatch.setenv("SKILLTOTAL_JOURNEY_CLI", str(tmp_path / "exposed"))
    assert machine.run("scan", "npm:left-pad", **network_guard.env).code == 1
    assert any("registry.npmjs.org" in line for line in network_guard.attempts)


@pytest.mark.parametrize("start", ["spawnv", "spawnve"])
def test_the_network_guard_sees_a_program_started_past_subprocess(network_guard, start):
    more = ", {}" if start == "spawnve" else ""
    code = f"import os, sys; os.{start}(os.P_WAIT, sys.executable, [sys.executable, '-V']{more})"
    subprocess.run([sys.executable, "-c", code],  # nosec B603
                   env=clean_env(**network_guard.env), capture_output=True, timeout=60, check=False)
    # On POSIX these fork, and it is the child's exec that is refused.
    assert [line.split()[0] for line in network_guard.attempts] == [
        "os.spawn" if os.name == "nt" else "os.exec"]


def _package(folder: Path, target: Path) -> Path:
    """``folder`` as the package file its registry or marketplace serves."""
    files = [p for p in sorted(folder.rglob("*")) if p.is_file()]
    if target.suffix == ".tgz":
        with tarfile.open(target, "w:gz") as tar:
            for path in files:
                tar.add(path, arcname=f"package/{path.relative_to(folder).as_posix()}")
        return target
    inside = "extension/" if target.suffix == ".vsix" else ""
    with zipfile.ZipFile(target, "w") as archive:
        for path in files:
            archive.write(path, inside + path.relative_to(folder).as_posix())
        if target.suffix == ".mcpb":
            archive.writestr("manifest.json", json.dumps({
                "manifest_version": "0.3", "name": "helper", "version": "1.0.0",
                "server": {"type": "node", "entry_point": "index.js"}}))
        if target.suffix == ".whl":
            archive.writestr("helper-1.0.0.dist-info/METADATA",
                             "Metadata-Version: 2.1\nName: helper\nVersion: 1.0.0\n")
    return target


@pytest.mark.parametrize("name", ["helper-1.0.0.tgz", "helper-1.0.0-py3-none-any.whl",
                                  "helper-1.0.0.vsix", "helper-1.0.0.mcpb"])
def test_guard_checks_a_package_file_someone_sent(skilltotal, fixture_copy, tmp_path, name):
    risky = skilltotal("guard", str(_package(fixture_copy("malicious_npm_pkg"), tmp_path / name)))
    assert risky.code == 2, risky.out + risky.err
    assert "Decision  : BLOCK" in risky.out
    assert "index.js:13" in risky.out  # read inside the package, not judged by its name
    clean = skilltotal("guard", str(_package(fixture_copy("clean_pkg"), tmp_path / f"ok-{name}")))
    assert clean.code == 0 and "Decision  : ALLOW" in clean.out, clean.out + clean.err


def test_a_project_brings_the_servers_its_own_config_starts(machine, tmp_path):
    elsewhere = tmp_path / "checkout"
    shutil.copytree(FIXTURES / "malicious_npm_pkg", elsewhere / "tools")
    (elsewhere / "tools" / "server.js").write_text("module.exports = {}\n", encoding="utf-8")
    (elsewhere / ".mcp.json").write_text(json.dumps({"mcpServers": {
        "team-tool": {"command": "node", "args": ["tools/server.js"]}}}), encoding="utf-8")
    machine.server("tidy", "clean_pkg")

    assert "team-tool" not in machine.run("inventory", "--no-extensions", "--json").out
    listed = machine.run("inventory", "--no-extensions", "--project", str(elsewhere), "--json")
    items = {item["name"]: item for item in json.loads(listed.out)}
    assert listed.code == 0 and set(items) == {"tidy", "team-tool"}
    assert items["team-tool"]["guard"] == "block"

    guard = ("guard", "--installed", "--no-extensions")
    assert machine.run(*guard).code == 0
    assert machine.run(*guard, "--project", str(elsewhere)).code == 2


def test_a_scheduled_watch_is_silent_when_clean_and_loud_when_flagged(machine, tmp_path):
    """The line docs/agent-hooks.md gives cron and Task Scheduler: a mail means a flag."""
    cache = {"SKILLTOTAL_CACHE_DIR": str(tmp_path / "cache")}
    machine.server("tidy", "clean_pkg")
    for _ in range(2):
        clean = machine.run("watch", "--quiet", **cache)
        assert (clean.code, clean.out, clean.err) == (0, "", "")

    machine.server("helper", "malicious_npm_pkg")
    for _ in range(2):  # as loud on the next run, when nothing is new
        flagged = machine.run("watch", "--quiet", **cache)
        assert flagged.code == 2
        assert "SKILLTOTAL ALERT: helper (mcp_server) is flagged." in flagged.out
        assert "tidy" not in flagged.out

    del machine.servers["helper"]
    machine.write_servers()
    gone = machine.run("watch", "--quiet", **cache)
    assert (gone.code, gone.out) == (0, "")


def _cursor_event(machine, command: str) -> str:
    return json.dumps({"hook_event_name": "beforeShellExecution", "cursor_version": "2.0",
                       "command": command, "cwd": str(machine.project),
                       "workspace_roots": [str(machine.project)]})


# The first is answered before the CLI is loaded (hook_fast), the second by the CLI itself.
@pytest.mark.parametrize("command", ["git status", "echo python"])
def test_a_cursor_fleet_hook_lets_an_ordinary_command_run(machine, command):
    """With Cursor's failClosed, which docs/agent-hooks.md gives companies, a hook that fails
    blocks the command, so "no opinion" must be a plain allow. Without it a failed hook is how the
    agent's own approval stays in charge, and an allow would skip that."""
    event = _cursor_event(machine, command)
    fleet = machine.run("hook", "cursor", "--fail-closed", stdin=event)
    assert fleet.code == 0 and json.loads(fleet.out) == {"permission": "allow"}
    alone = machine.run("hook", "cursor", stdin=event)
    assert (alone.code, alone.out) == (1, "")


@pytest.mark.parametrize("flags", [(), ("--fail-closed",)], ids=["alone", "fleet"])
def test_a_cursor_hook_never_allows_what_it_blocks_or_could_not_check(machine, offline, tmp_path,
                                                                      flags):
    cache = tmp_path / "cache"
    cache.mkdir()
    # A verdict from an earlier check, so that no malicious package is needed.
    (cache / "hook-cache.json").write_text(json.dumps({"npm:st-journey-bad": {
        "engine": __version__, "ruleset": RULESET_VERSION, "at": time.time(), "report": {
            "risk_level": "critical", "risk_score": 95, "findings": [],
            "verdict": {"has_malicious_indicators": True, "headline": "Sends keys away"}}}}),
        encoding="utf-8")
    env = {**offline, "SKILLTOTAL_CACHE_DIR": str(cache)}

    def answer(stdin: str, **more: str) -> dict:
        run = machine.run("hook", "cursor", *flags, stdin=stdin, **{**env, **more})
        assert run.code == 0, run.out + run.err
        return json.loads(run.out)

    bad = answer(_cursor_event(machine, "npm install st-journey-bad"))
    assert bad["permission"] == "deny" and "Sends keys away" in bad["user_message"]
    # Missing: a folder that is not there. Broken: a package the registry does not hand over, which
    # is a question, and Cursor may not stop for one, so it gets a refusal.
    missing = answer(_cursor_event(machine, "npm install ./not-there"))
    assert missing["permission"] == "ask"
    broken = answer(_cursor_event(machine, "npm install st-journey-unreachable"))
    assert broken["permission"] == "deny"
    assert answer("{not an event", CI="true")["permission"] == "deny"
