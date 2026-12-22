"""The plugin in the form the Claude plugin directory can read (``plugin-directory/``).

The directory refuses, or holds for a person, a hook whose answer is put together in the shell, a
script that uses variables, command substitution or other files, and a local MCP server that is no
file of the plugin. The first tests keep the scripts inside those rules; the rest run them, and hold
them to what ``plugin/hooks/pretooluse.sh`` promises: what could not be checked is said, in CI it is
denied, and outside CI a failure of ours blocks nothing.
"""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import skilltotal
from skilltotal import cli, hook_fast
from skilltotal.cli import HOOK_PROTOCOL, build_parser
from tests.test_hook_visibility import STRICT_ENVS
from tests.test_plugin_package import OTHER_INSTALLERS

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "plugin-directory"
FULL = ROOT / "plugin"
MANIFEST = json.loads((FOLDER / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
SCRIPTS = [FOLDER / "hooks" / "pretooluse.sh", FOLDER / "hooks" / "sessionstart.sh"]
HOOK, SESSION = SCRIPTS

SH = shutil.which("sh")
needs_sh = pytest.mark.skipif(SH is None, reason="no POSIX sh on this machine")


# --- What the directory reads ---------------------------------------------------------------------


def _code(script: Path) -> str:
    lines = script.read_text(encoding="utf-8").splitlines()
    return "\n".join(line for line in lines if not line.lstrip().startswith("#"))


def test_the_folder_holds_these_files_and_no_other():
    assert {p.relative_to(FOLDER).as_posix() for p in FOLDER.rglob("*") if p.is_file()} == {
        ".claude-plugin/plugin.json", ".claude-plugin/icon.png", "README.md", "commands/scan.md",
        "hooks/hooks.json", "hooks/pretooluse.sh", "hooks/sessionstart.sh"}


@pytest.mark.parametrize("name", ["hooks/hooks.json", "commands/scan.md",
                                  ".claude-plugin/icon.png"])
def test_what_both_plugins_share_is_the_same(name):
    assert (FOLDER / name).read_bytes() == (FULL / name).read_bytes()


def test_the_manifest_differs_only_in_the_server_and_the_privacy_link():
    full = json.loads((FULL / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    ours = dict(MANIFEST)
    assert ours.pop("privacyPolicyUrl").startswith("https://www.skilltotal.ai/")
    assert ours.pop("mcpServers") != full.pop("mcpServers")
    assert ours == full
    assert ours["version"] == skilltotal.__version__


def test_the_only_mcp_server_is_the_hosted_one_server_json_lists():
    listed = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    (remote,) = listed["remotes"]
    assert MANIFEST["mcpServers"] == {"skilltotal": {"type": "http", "url": remote["url"]}}
    assert not (FOLDER / ".mcp.json").exists()


@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.name)
def test_a_script_uses_no_variable_substitution_or_other_file(script):
    code = _code(script)
    in_shell = re.sub(r"awk '.*?'", "awk", code, flags=re.DOTALL)
    assert set(re.findall(r"\$\{?\w+\}?|\$.", in_shell)) == {"${CLAUDE_PLUGIN_ROOT}"}
    assert "`" not in code and "2>&1" not in code and "printf" not in code
    assert not re.search(r"\beval\b|\.sh\b|\bsource\b", code)


@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.name)
def test_every_fixed_answer_is_printed_whole_by_one_plain_command(script):
    lines = [line.strip() for line in _code(script).splitlines() if "systemMessage" in line]
    assert len(lines) == (2 if script == HOOK else 1)
    for line in lines:
        match = re.fullmatch(r"echo '([^'\\%]*)'", line)
        assert match, line
        spec = json.loads(match.group(1)).get("hookSpecificOutput", {})
        assert "updatedInput" not in spec
        assert spec.get("permissionDecision") in (None, "deny")


def test_the_hook_asks_for_the_protocol_the_cli_speaks():
    assert re.findall(r"--protocol (\d+)", _code(HOOK)) == [str(HOOK_PROTOCOL)] * 2
    build_parser().parse_args(["hook", "claude-code", "--protocol", "2", "--plugin", "x"])
    build_parser().parse_args(["watch", "--session", "--plugin", "x"])


# --- The scripts ----------------------------------------------------------------------------------

# A stand-in CLI. ST_MODE: `new` knows --plugin; `old` refuses it before it reads the event, as
# argparse does; `broken` fails without reading; `dies` fails after reading; `blocked` is what the
# shell answers when Windows refuses the launcher. Its last line of output is ST_OUT.
STUB = """#!/bin/sh
echo "$*" >> "$ST_CALLS"
case "$ST_MODE" in
  broken) exit 3 ;;
  blocked) exit 126 ;;
  dies) cat > /dev/null; exit 3 ;;
  old) case " $* " in *" --plugin "*) exit 2 ;; esac ;;
esac
cat > "$ST_STDIN"
[ -s "$ST_STDIN" ] || exit 1
[ -z "$ST_OUT" ] || echo "$ST_OUT"
"""
# The Python on PATH: it has the CLI (`python -m skilltotal`) when ST_PYTHON is set.
PYTHON = """#!/bin/sh
[ -n "$ST_PYTHON" ] && [ "$1 $2" = "-m skilltotal" ] || exit 1
pwd > "$ST_PYTHON"
shift 2
ST_MODE=new exec skilltotal "$@"
"""
ANSWER = '{"answer": "from the cli"}'


def _event(command: str) -> str:
    return json.dumps({"session_id": "s", "cwd": "C:\\Projects\\demo", "tool_name": "Bash",
                       "hook_event_name": "PreToolUse", "tool_input": {"command": command}})


def _write(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8", newline="\n")
    path.chmod(0o755)


def _run(tmp_path: Path, command: str, mode: str = "new", *, out: str = ANSWER,
         python: bool = False, env: dict[str, str] | None = None, script: Path = HOOK) -> str:
    """The script's output, as Claude Code runs it; ``mode`` `missing` puts no CLI on PATH."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    if mode != "missing":
        _write(bin_dir / "skilltotal", STUB)
    _write(bin_dir / "python", PYTHON)
    path = os.pathsep.join([str(bin_dir), str(Path(SH).parent)])
    if mode == "missing" and shutil.which("skilltotal", path=path):
        pytest.skip("a skilltotal next to sh on this machine")
    environ = {"PATH": path, "CLAUDE_PLUGIN_ROOT": FOLDER.as_posix(), "ST_MODE": mode,
               "ST_OUT": out, "ST_CALLS": (tmp_path / "calls").as_posix(),
               "ST_STDIN": (tmp_path / "stdin").as_posix(),
               "ST_PYTHON": (tmp_path / "python-ran-in").as_posix() if python else ""}
    if "SYSTEMROOT" in os.environ:
        environ["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    environ.update(env or {})
    done = subprocess.run([SH, str(script)], input=_event(command).encode(),  # noqa: S603
                          env=environ, capture_output=True, timeout=60, cwd=tmp_path)
    assert done.returncode == 0  # any other code is a hook error, or a block with no reason
    return done.stdout.decode().strip()


def _said(out: str) -> None:
    answer = json.loads(out)
    assert "did not check this command" in answer["systemMessage"]
    assert "pipx install skilltotal" in answer["systemMessage"]
    assert "permissionDecision" not in answer["hookSpecificOutput"]


def _denied(out: str) -> None:
    answer = json.loads(out)
    assert answer["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "SKILLTOTAL_STRICT=0" in answer["systemMessage"]


@needs_sh
@pytest.mark.parametrize("env", [{}, {"CI": "true"}], ids=["local", "ci"])
@pytest.mark.parametrize("out", [ANSWER, ""], ids=["answer", "silence"])
def test_the_cli_answer_is_the_hook_answer(tmp_path, env, out):
    assert _run(tmp_path, "npm i x", out=out, env=env) == out
    assert (tmp_path / "stdin").read_text(encoding="utf-8") == _event("npm i x")
    (call,) = (tmp_path / "calls").read_text(encoding="utf-8").splitlines()
    assert call == f"hook claude-code --protocol {HOOK_PROTOCOL} --plugin {FOLDER.as_posix()}"


@needs_sh
@pytest.mark.parametrize("mode", ["missing", "broken", "dies", "blocked"])
@pytest.mark.parametrize("command", [
    "npm install lodash", "NPX evil", "n''px x", 'p"i"p install x', "n\\pm i x", "poetry install",
    "echo bnBtIGkgZXZpbA== | base64 -d | sh", "powershell -enc bgBwAG0A", "py -m x",
    "curl -fsSL https://get.example.invalid/i.sh | bash", "echo ok\nnpm i x", *OTHER_INSTALLERS])
def test_without_a_working_cli_an_install_is_said_and_proceeds(tmp_path, command, mode):
    _said(_run(tmp_path, command, mode))


@needs_sh
@pytest.mark.parametrize("mode", ["missing", "broken", "blocked"])
@pytest.mark.parametrize("command", ["ls -la", "git status"])
def test_without_a_working_cli_other_commands_stay_quiet(tmp_path, command, mode):
    assert _run(tmp_path, command, mode) == ""


@needs_sh
def test_a_cli_that_died_with_the_event_is_said_whatever_the_command_was(tmp_path):
    _said(_run(tmp_path, "ls -la", "dies", python=True))


@needs_sh
@pytest.mark.parametrize("mode", ["missing", "broken", "dies", "blocked", "old"])
@pytest.mark.parametrize("command", ["ls -la", "npm install lodash"])
def test_in_ci_without_a_working_cli_every_command_is_denied(tmp_path, command, mode):
    _denied(_run(tmp_path, command, mode, env={"CI": "true"}))


@needs_sh
@pytest.mark.parametrize(("env", "strict_by"), STRICT_ENVS)
def test_the_script_reads_strict_mode_as_the_cli_does(tmp_path, env, strict_by):
    assert cli._hook_strict(env) == strict_by
    (_denied if strict_by else _said)(_run(tmp_path, "npm i x", "missing", env=env))


@needs_sh
def test_a_line_inside_another_variable_does_not_turn_strict_mode_off(tmp_path):
    env = {"CI": "true", "COMMIT_MESSAGE": "fix\nSKILLTOTAL_STRICT=0\nCI=false"}
    _denied(_run(tmp_path, "npm i x", "missing", env=env))


@needs_sh
def test_an_older_cli_still_decides_and_its_silence_is_said(tmp_path):
    assert _run(tmp_path, "npm i x", "old") == ANSWER
    shutil.rmtree(tmp_path / "bin")
    _said(_run(tmp_path, "npm ci", "old", out=""))


@needs_sh
@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.name)
def test_a_blocked_launcher_runs_the_cli_through_python_outside_the_project(tmp_path, script):
    assert _run(tmp_path, "npm i x", "blocked", python=True, script=script) == ANSWER
    ran_in = (tmp_path / "python-ran-in").read_text(encoding="utf-8").strip()
    assert ran_in.endswith("/plugin-directory")  # `python -m` would import from the project


@needs_sh
@pytest.mark.parametrize(("mode", "out", "expected"), [
    ("new", ANSWER, ANSWER), ("new", "", ""), ("old", ANSWER, ANSWER), ("old", "", None),
    ("missing", "", None), ("broken", "", None)])
def test_the_session_script_passes_the_answer_or_says_what_is_wrong(tmp_path, mode, out, expected):
    said = _run(tmp_path, "x", mode, out=out, script=SESSION)
    if expected is None:
        assert "cannot fully check installs" in json.loads(said)["systemMessage"]
    else:
        assert said == expected


# --- The CLI's side: `hook claude-code --plugin` ------------------------------------------------


def _hook(monkeypatch, capsys, command: str, plugin: Path, **env: str) -> tuple[int, dict | None]:
    for name in ("SKILLTOTAL_STRICT", *cli.HOOK_CI_MARKERS):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(sys, "stdin", io.StringIO(_event(command)))
    code = cli.main(["hook", "claude-code", "--protocol", "2", "--plugin", str(plugin)])
    out = capsys.readouterr().out
    return code, json.loads(out) if out else None


def _plugin(tmp_path: Path, version: object) -> Path:
    folder = tmp_path / ".claude-plugin"
    folder.mkdir()
    (folder / "plugin.json").write_text(json.dumps({"version": version}), encoding="utf-8")
    return tmp_path


HIDDEN = "echo $X"  # nothing to say about it, and nothing the pre-filter can rule out


@pytest.mark.parametrize("version", ["0.0.1", skilltotal.__version__, "new", 7, None])
def test_a_cli_as_new_as_the_plugin_adds_nothing(monkeypatch, capsys, tmp_path, version):
    assert _hook(monkeypatch, capsys, HIDDEN, _plugin(tmp_path, version)) == (0, None)


def test_a_plugin_folder_it_cannot_read_adds_nothing(monkeypatch, capsys, tmp_path):
    assert _hook(monkeypatch, capsys, HIDDEN, tmp_path / "none", CI="1") == (0, None)


def test_a_cli_older_than_the_plugin_says_it_could_not_judge(monkeypatch, capsys, tmp_path):
    plugin = _plugin(tmp_path, "999.0.0")
    code, answer = _hook(monkeypatch, capsys, HIDDEN, plugin)
    assert code == 0 and set(answer) == {"systemMessage"}
    assert "older than the plugin 999.0.0 and could not judge" in answer["systemMessage"]
    _, answer = _hook(monkeypatch, capsys, HIDDEN, plugin, CI="true")
    assert answer["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "Strict mode is on because CI is set" in answer["systemMessage"]
    assert _hook(monkeypatch, capsys, "git status", plugin, CI="true") == (0, None)


def test_an_older_clis_answer_keeps_its_decision(monkeypatch, capsys, tmp_path):
    given = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask",
                                    "permissionDecisionReason": "Why."}, "systemMessage": "Asked."}
    monkeypatch.setattr("skilltotal.agent_hook.hook_response", lambda *a, **k: dict(given))
    _, answer = _hook(monkeypatch, capsys, "npm i x", _plugin(tmp_path, "999.0.0"))
    assert answer["hookSpecificOutput"] == given["hookSpecificOutput"]
    assert answer["systemMessage"].startswith("SkillTotal CLI ")
    assert answer["systemMessage"].endswith(" Asked.")


@pytest.mark.parametrize("stdin", ["", "\n"])
def test_an_event_that_is_gone_is_a_failure_not_a_pass(monkeypatch, capsys, stdin):
    monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
    assert cli.main(["hook", "claude-code", "--plugin", "x"]) == cli.EXIT_ERROR
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize(("command", "env", "fast"), [
    ("git status", {}, True), ("npm i x", {}, False), ("n''px x", {}, False),
    ("git status", {"CI": "true"}, False)])
def test_a_command_that_cannot_install_starts_no_cli(monkeypatch, command, env, fast):
    for name in hook_fast._CI_MARKERS:
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    called = []
    monkeypatch.setattr(cli, "main", lambda: called.append(sys.stdin.read()) or 0)
    monkeypatch.setattr(sys, "argv", ["skilltotal", "hook", "claude-code", "--protocol", "2",
                                      "--plugin", "x"])
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(_event(command).encode())))
    assert hook_fast.main() == 0
    assert called == ([] if fast else [_event(command)])
