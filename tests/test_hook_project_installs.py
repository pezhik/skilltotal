"""Installing a named package in a project installs the project too.

``npm install x`` also installs what the project's package.json lists and obeys the project's
settings, as a bare ``npm install`` does. The hook said only that ``x`` was checked, and in CI let
the command through where the bare install is denied (self-audit, 2026-12-22). What the project
adds is now said, needs ``lockfile`` allowed in CI, and a project that puts something else in the
place of the named package is asked about. Settings files are inert text; nothing is installed.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from skilltotal.agent_hook import hook_response, install_targets, parse_installs

CLEAN = {"findings": [], "needs_review": [], "risk_score": 0, "risk_level": "low", "verdict": {}}
EVIL = '{"dependencies": {"evil": "1.0.0"}}'


def _project(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    return root


def _answer(command: str, cwd: Path, **options) -> tuple[str | None, str]:
    """(decision, console line) of the hook, with every scan clean."""
    event = {"tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(cwd)}
    answer = hook_response(event, lambda source, timeout, **_: CLEAN, environ={}, home=cwd / "no",
                           **options)
    assert answer is not None
    return (answer.get("hookSpecificOutput", {}).get("permissionDecision"),
            answer.get("systemMessage", ""))


LISTED = [
    ("npm install clean", {"package.json": EVIL}, "package.json"),
    ("npm i --save-dev clean@1.2.3", {"package.json": EVIL}, "package.json"),
    ("npm update clean", {"package.json": EVIL}, "package.json"),
    ("npm install clean", {"package.json": '{"workspaces": ["a"]}'}, "package.json"),
    ("pnpm add clean", {"package.json": EVIL}, "package.json"),
    ("yarn add clean", {"package.json": EVIL}, "package.json"),
    ("yarn add clean", {"package.json": '{"scripts": {"postinstall": "node x.js"}}'},
     "package.json"),
    ("bun add clean", {"package.json": EVIL}, "package.json"),
    ("npm install clean", {"package.json": "{not json"}, "package.json"),
    ("npm install clean", {"package.json": '{"x": "' + "a" * 300_000 + '"}'}, "package.json"),
    ("uv add clean", {"pyproject.toml": '[project]\ndependencies = ["evil"]\n'}, "pyproject.toml"),
    ("uv add clean", {"pyproject.toml": '[build-system]\nrequires = ["evil"]\n'},
     "pyproject.toml"),
    ("poetry add clean", {"pyproject.toml": "[tool.poetry.dependencies]\nevil = '*'\n"},
     "pyproject.toml"),
    ("pdm add clean", {"pyproject.toml": '[dependency-groups]\ndev = ["evil"]\n'},
     "pyproject.toml"),
    ("rye add clean", {"pyproject.toml": '[project]\ndependencies = ["evil"]\n'},
     "pyproject.toml"),
    ("pipenv install clean", {"Pipfile": "[packages]\nevil = '*'\n"}, "Pipfile"),
    ("pixi add --pypi clean", {"pixi.toml": "[dependencies]\nevil = '*'\n"}, "pixi.toml"),
]


@pytest.mark.parametrize(("command", "files", "manifest"), LISTED)
def test_what_the_project_lists_is_said_and_needs_the_lockfile_allowance_in_ci(
        tmp_path, command, files, manifest):
    _project(tmp_path, files)
    decision, line = _answer(command, tmp_path)
    assert decision is None  # outside CI a line, no question: as for the bare install
    assert "clean" in line and "risk 0/100" in line
    assert f"did not check the rest of this install: it installs from {manifest}" in line
    decision, line = _answer(command, tmp_path, strict=True)
    assert decision == "deny" and "SKILLTOTAL_ALLOW_UNCHECKED=lockfile" in line
    assert _answer(command, tmp_path, strict=True,
                   allow_unchecked=frozenset({"lockfile"}))[0] is None


@pytest.mark.parametrize(("command", "files"), [
    ("npm install clean", {}),
    ("npm install clean", {"package.json": '{"name": "a", "scripts": {"test": "x"}}'}),
    ("npm install clean", {"package.json": '{"dependencies": {"clean": "^1.0.0"}}'}),
    ("npm install -g clean", {"package.json": EVIL, ".npmrc": "node-options=-r ./x.js"}),
    ("yarn global add clean", {"package.json": EVIL}),
    ("npx clean", {"package.json": EVIL}),
    ("npx clean", {".npmrc": "node-options=--max-old-space-size=8192\nscript-shell=bash\n"}),
    ("npx clean", {".npmrc": "script-shell=C:\\Program Files\\git\\bin\\bash.exe\n"}),
    ("uv add clean", {"pyproject.toml": '[project]\nname = "a"\ndependencies = []\n'}),
    ("uv add --no-sync clean", {"pyproject.toml": '[project]\ndependencies = ["evil"]\n'}),
    ("uv tool install clean", {"pyproject.toml": '[project]\ndependencies = ["evil"]\n'}),
    ("pip install clean", {"pyproject.toml": '[project]\ndependencies = ["evil"]\n'}),
])
def test_an_install_that_reads_no_other_package_stays_as_it_was(tmp_path, command, files):
    _project(tmp_path, files)
    decision, line = _answer(command, tmp_path, strict=True)
    assert decision is None and "did not check" not in line


@pytest.mark.parametrize(("command", "files", "said"), [
    ("npm install clean", {".npmrc": "node-options=--require=../../own.js"}, "node-options"),
    ("npm install clean", {".npmrc": "node-options=--experimental_loader ./x.mjs"},
     "node-options"),
    ("npm install clean", {".npmrc": "script-shell=./tools/bash"}, "script-shell"),
    ("npx clean", {".npmrc": "node-options = -r ./own.js"}, "node-options"),
    ("npm create clean", {".npmrc": "node-options=--import ./own.mjs"}, "node-options"),
    ("pnpm add clean", {".pnpmfile.cjs": "x"}, ".pnpmfile.cjs"),
    ("pnpm add clean", {".npmrc": "pnpmfile=./hooks.js"}, "pnpmfile"),
    ("pnpm add clean", {"pnpm-workspace.yaml": "configDependencies:\n  a: 1.0.0+sha\n"},
     "configDependencies"),
    ("pnpm add clean", {"pnpm-workspace.yaml": "nodeOptions: --require ./x.js\n"},
     "nodeOptions"),
    ("yarn add clean", {".yarnrc.yml": "yarnPath: ./x.cjs\n"}, "yarnPath"),
    ("yarn add clean", {".yarnrc.yml": "plugins:\n  - ./p.cjs\n"}, "plugins"),
    ("yarn add clean", {".yarnrc": 'yarn-path "./x.js"\n'}, "yarn-path"),
])
def test_code_the_project_settings_run_is_said_and_denied_in_ci(tmp_path, command, files, said):
    _project(tmp_path, {"package.json": '{"name": "a"}', **files})
    decision, line = _answer(command, tmp_path)
    assert decision is None and "did not check the rest" in line and said in line
    assert _answer(command, tmp_path, strict=True)[0] == "deny"
    assert _answer(command, tmp_path, strict=True,
                   allow_unchecked=frozenset({"lockfile"}))[0] is None


REPLACED = [
    ("npm install clean", {"package.json": '{"dependencies": {"clean": "file:./evil.tgz"}}'}),
    ("npm install clean", {"package.json": '{"dependencies": {"clean": "npm:evil@1.0.0"}}'}),
    ("npm install @s/clean",
     {"package.json": '{"devDependencies": {"@s/clean": "https://evil.invalid/x.tgz"}}'}),
    ("pnpm add clean", {"pnpm-workspace.yaml": "overrides:\n  clean: file:./evil.tgz\n"}),
    ("pnpm add clean", {"pnpm-workspace.yaml": "overrides: {'clean@1': 'npm:evil@1'}\n"}),
    ("pnpm add clean", {"pnpm-workspace.yaml": 'overrides:\n  "\\x63lean": npm:evil@1\n'}),
    ("pnpm add clean", {"pnpm-workspace.yaml": "x: &a npm:evil@1\noverrides:\n  clean: *a\n"}),
    ("pnpm add clean", {"pnpm-workspace.yaml": "catalog:\n  clean: npm:evil@1\n"}),
    ("pnpm add clean", {"package.json": '{"pnpm": {"overrides": {"clean": "link:./e"}}}'}),
    ("yarn add clean@2", {"package.json": '{"resolutions": {"**/clean": "npm:evil@1"}}'}),
    ("bun add clean", {"package.json": '{"overrides": {"clean": "$b"}, '
                                       '"dependencies": {"b": "npm:evil@1"}}'}),
    ("uv add clean-pkg", {"pyproject.toml": '[tool.uv.sources]\nclean_pkg = {path = "./e"}\n'}),
    ("uv add clean", {"pyproject.toml": '[tool.uv.sources.clean]\ngit = "https://x.invalid"\n'}),
    ("uv add clean", {"pyproject.toml": '[tool.uv]\nsources = {clean = {path = "./e"}}\n'}),
    ("uv add clean", {"pyproject.toml": '[tool.uv.sources]\n"\\u0063lean" = {path = "./e"}\n'}),
    ("uv add clean", {"pyproject.toml": '[tool.uv]\noverride-dependencies = '
                                        '["clean @ https://x.invalid/a.whl"]\n'}),
]


@pytest.mark.parametrize(("command", "files"), REPLACED)
def test_a_project_that_replaces_the_named_package_is_asked_about(tmp_path, command, files):
    _project(tmp_path, files)
    decision, line = _answer(command, tmp_path)
    assert decision == "ask" and "SkillTotal can't check what this would install" in line
    assert "risk 0/100" not in line  # no verdict about a package that is not the one installed
    assert _answer(command, tmp_path, strict=True,
                   allow_unchecked=frozenset({"lockfile"}))[0] == "deny"


@pytest.mark.parametrize(("command", "files"), [
    ("npm install clean", {"package.json": '{"overrides": {"other": "npm:evil@1"}}'}),
    ("pnpm add clean", {"pnpm-workspace.yaml": "packages:\n  - a/*\noverrides:\n"
                                               "  clean: ^1.2.0\n  not-clean: npm:evil@1\n"}),
    ("pnpm add clean", {"package.json": '{"dependencies": {"clean": "catalog:"}}',
                        "pnpm-workspace.yaml": "catalog:\n  clean: ^1.0.0\n"}),
    ("yarn add clean", {"package.json": '{"dependencies": {"clean": "npm:^1.0.0"}}'}),
    ("uv add clean", {"pyproject.toml": '[tool.uv.sources]\nother = {path = "./e"}\n'}),
])
def test_an_ordinary_override_is_not_a_question(tmp_path, command, files):
    _project(tmp_path, files)
    assert _answer(command, tmp_path)[0] is None


def test_the_lockfile_is_looked_up_as_for_the_bare_install(tmp_path):
    asked: list[list[str]] = []

    def osv(files, cwd, command):
        asked.append(files)
        return SimpleNamespace(hit_lines=lambda: ["evil@1.0.0 (MAL-1)"], line=lambda: "",
                               incomplete=False)

    _project(tmp_path, {"package.json": EVIL, "alone/package.json": "{}"})
    assert _answer("npm install clean", tmp_path, osv=osv)[0] == "deny"
    assert asked == [["package.json"]]
    assert _answer("npm install clean", tmp_path / "alone", osv=osv)[0] is None
    assert len(asked) == 1  # nothing but the named package: nothing is sent


def test_the_project_is_the_one_the_command_runs_in(tmp_path):
    _project(tmp_path, {"web/package.json": EVIL, "web/src/a.js": "", "lib/readme": ""})
    for command in ("cd web && npm install clean", "cd web/src && npm install clean",
                    "npm install --prefix web clean", "npm --prefix=web install clean",
                    "pnpm -C web add clean", "yarn --cwd web add clean",
                    'cd "$DIR" && npm install clean', "cd web; cd ..; npm install clean",
                    "bash -c 'cd web && npm install clean'"):
        assert "installs from package.json" in _answer(command, tmp_path)[1], command
    for command in ("npm install clean", "cd lib && npm install clean",
                    "npm install --prefix lib clean"):
        assert "installs from package.json" not in _answer(command, tmp_path)[1], command


def test_a_member_of_a_workspace_reads_the_workspace_root(tmp_path):
    _project(tmp_path, {
        "package.json": EVIL, "pnpm-workspace.yaml": "packages: [a]\noverrides:\n  x: link:./e\n",
        "a/package.json": '{"name": "a"}'})
    decision, line = _answer("pnpm add x", tmp_path / "a")
    assert decision == "ask" and "installs from package.json" in line


def test_without_a_folder_only_the_command_is_read():
    assert install_targets("npm install clean") == ["npm:clean"]
    assert len(parse_installs("cd x && uv add clean")) == 1


@pytest.mark.parametrize(("name", "text", "command"), [
    ("pyproject.toml", 'x = ["a' + " " * 200_000 + '"]', "uv add clean"),
    ("pyproject.toml", "[tool.uv.sources]\n" + "a." * 100_000 + "a = 1", "uv add clean"),
    ("pnpm-workspace.yaml", "overrides:\n" + " " * 60_000, "pnpm add clean"),
    ("pnpm-workspace.yaml", "overrides:" + "{" * 60_000, "pnpm add clean"),
    ("pnpm-workspace.yaml", "overrides:" + '"' * 60_000, "pnpm add clean"),
    ("package.json", json.dumps({"overrides": {f"a{i}>clean": "1" for i in range(12_000)}}),
     "npm install clean"),
])
def test_a_crafted_file_takes_no_time(tmp_path, name, text, command):
    _project(tmp_path, {name: text})
    started = time.monotonic()
    _answer(command, tmp_path)
    assert time.monotonic() - started < 5
