"""Everything deprecated, in one list (`skilltotal/deprecations.py`).

docs/releasing.md promises that something stable is marked deprecated in the changelog, warns where
it can, goes on working, and is removed only in the next major release. Each entry is held to that:
its changelog line, its replacement, the notice, and the same exit code and stdout as before. The
snippets are inert detection fixtures written to temp files, never executed.
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
from pathlib import Path

import pytest

from skilltotal import cli
from skilltotal.cli import EXIT_FAIL_ON_HIGH, EXIT_OK, build_parser, main
from skilltotal.deprecations import DEPRECATED, REMOVED_IN, notice
from skilltotal.hook_setup import BY_NAME
from skilltotal.models import NeedsReview
from tests.test_agent_adapters import EVENTS, answer, run, stub_decide
from tests.test_guard_accept import DECODE_EVAL_JS, fake_home  # noqa: F401 - a fixture
from tests.test_inventory_extensions import CLEAN_JS, PICKLE_PY, _extension, _manifest

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"
# Hidden from the help because only our own plugin and processes pass them.
INTERNAL = {"watch --session", "watch --plugin", "hook claude-code --supervise",
            "hook claude-code --scan-into"}
WITHOUT_REPLACEMENT = {"scan --provenance"}
# Three risky constructs: high risk, and not malicious.
RISKY = {"quill.py": PICKLE_PY + "\nimport os\n\ndef ls(name):\n    os.system('ls ' + name)\n",
         "run.js": 'const cp = require("child_process");\n'
                   'exports.ls = (name) => cp.exec("ls " + name);\n'}


# --- The promise, for every entry ----------------------------------------------------------------


def _hidden(parser, path=""):
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for name, command in action.choices.items():
                yield from _hidden(command, f"{path} {name}")
        elif action.help == argparse.SUPPRESS:
            yield f"{path} {action.option_strings[-1]}".strip()


def test_an_option_is_hidden_when_it_is_deprecated_and_only_then():
    options = {item for item in DEPRECATED if " --" in item}
    assert set(_hidden(build_parser())) - INTERNAL == options


@pytest.mark.parametrize("item", DEPRECATED)
def test_the_changelog_says_it_is_deprecated(item):
    sections = re.findall(r"^### Deprecated\n(.*?)(?=^##|\Z)",
                          (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), re.M | re.S)
    assert any(line.startswith(f"- `{item}`") for text in sections for line in text.splitlines())


@pytest.mark.parametrize("item", DEPRECATED)
def test_the_notice_is_one_line_with_a_replacement_the_cli_accepts(item):
    text = notice(item)
    assert "\n" not in text and f"`skilltotal {item}` is deprecated" in text and REMOVED_IN in text
    commands = re.findall(r"`skilltotal ([^`]+)`", DEPRECATED[item])
    if item in WITHOUT_REPLACEMENT:
        assert not commands and "no replacement" in text
        return
    (command,) = commands
    build_parser().parse_args(shlex.split(command))
    assert not any(command.startswith(old) and command[len(old):len(old) + 1] in ("", " ")
                   for old in DEPRECATED), "the replacement is deprecated too"


# --- Each one works as before, and says it is deprecated -----------------------------------------


def _main(capsys, *argv):
    code = main([str(a) for a in argv])
    return code, *capsys.readouterr()


@pytest.mark.parametrize("output", [(), ("--json",)], ids=["text", "json"])
@pytest.mark.parametrize(("component", "expected"), [
    ("clean_pkg", EXIT_OK), ("malicious_npm_pkg", EXIT_FAIL_ON_HIGH), ("capability", EXIT_OK)])
def test_fail_on_high(component, expected, output, tmp_path, capsys):
    source = FIXTURES / component
    if component == "capability":  # high severity, and not a risk
        source = tmp_path / "component"
        source.mkdir()
        (source / "m.py").write_text("eval(user_input)\n", encoding="utf-8")
    code, out, err = _main(capsys, "scan", source, "--fail-on", "high", *output)
    old_code, old_out, old_err = _main(capsys, "scan", source, "--fail-on-high", *output)
    assert old_code == code == expected
    assert _steady(old_out) == _steady(out)
    first, *rest = old_err.splitlines()
    assert first == f"warning: {notice('scan --fail-on-high')}"
    assert rest == err.replace("gate: --fail-on high ", "gate: --fail-on-high ").splitlines()


@pytest.mark.parametrize(("flags", "gates"), [
    (["--fail-on-high"], ["high", "score"]),
    (["--fail-on", "high"], ["high", "score"]),
    (["--fail-on", "none", "--fail-on-high"], ["high"]),
    (["--fail-on", "none", "--fail-on", "high"], ["high", "score"]),  # the last --fail-on wins
], ids=" ".join)
def test_fail_on_high_next_to_a_score_gate_in_the_config(flags, gates, tmp_path, capsys):
    """The two are the same when used alone, and not after `--fail-on none`."""
    config = tmp_path / ".skilltotal.toml"
    config.write_text("fail_on_score = 1\n", encoding="utf-8")
    code, _, err = _main(capsys, "scan", FIXTURES / "malicious_npm_pkg", "--config", config, *flags)
    assert code == EXIT_FAIL_ON_HIGH
    tripped = [line for line in err.splitlines() if line.startswith("gate: ")]
    assert ["score" if "fail_on_score" in line else "high" for line in tripped] == gates


def _steady(out: str) -> str:
    """The output without what differs between two runs of the same scan: the time."""
    return re.sub(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d[^\s\"]*", "TIME", out)


def test_provenance(monkeypatch, capsys):
    note = NeedsReview(category="provenance", title="Recently published", reason="r")
    monkeypatch.setattr("skilltotal.provenance.collect_provenance", lambda source: [note])
    source = FIXTURES / "malicious_npm_pkg"
    code, out, err = _main(capsys, "scan", source, "--fail-on", "high", "--json")
    old_code, old_out, old_err = _main(capsys, "scan", source, "--fail-on", "high", "--json",
                                       "--provenance")
    assert old_code == code == EXIT_FAIL_ON_HIGH
    report, old = json.loads(_steady(out)), json.loads(_steady(old_out))
    assert old["needs_review"].pop()["title"] == "Recently published"
    assert old["metadata"].pop("provenance_checked") is True
    assert old == report
    assert old_err.splitlines() == [f"warning: {notice('scan --provenance')}", *err.splitlines()]


def test_inventory_write_accept(fake_home, tmp_path, capsys):  # noqa: F811
    _installed(fake_home)
    path = tmp_path / "accept.json"
    code, out, err = _main(capsys, "inventory", "--json")
    old_code, old_out, old_err = _main(capsys, "inventory", "--json", "--write-accept", path)
    assert (old_code, old_out) == (code, out) and code == EXIT_OK
    assert len(_entries(path)) == 3
    first, *rest = old_err.splitlines()
    assert first == f"warning: {notice('inventory --write-accept')}"
    assert [line for line in rest if not line.startswith("3 entr(ies) added to")] == \
        err.splitlines()


# `watch --known-malware`: test_sentinel.py, in every state a watch can end in.


@pytest.mark.parametrize("decision", ["deny", "ask", None])
def test_a_live_windsurf_hook_never_says_it_is_deprecated(decision, monkeypatch, capsys):
    stub_decide(monkeypatch, answer(decision))
    code, out, err = run(monkeypatch, capsys, "windsurf", json.dumps(EVENTS["windsurf"]))
    assert code == (2 if decision else 0)
    assert "deprecated" not in (out + err).lower()


def test_hook_install_and_status_say_windsurf_is_deprecated(tmp_path, monkeypatch, capsys):
    home = tmp_path / "home"
    (home / ".codeium" / "windsurf").mkdir(parents=True)
    monkeypatch.setattr(cli, "_home", lambda: home)
    monkeypatch.chdir(tmp_path)
    said = notice("hook windsurf")
    assert said not in _main(capsys, "hook", "status")[1]  # nothing installed yet
    code, out, _ = _main(capsys, "hook", "install", "--agent", "windsurf")
    assert code == EXIT_OK and f"  {said}" in out.splitlines()
    assert (home / BY_NAME["windsurf"].user_file).is_file()
    assert f"  {said}" in _main(capsys, "hook", "status")[1].splitlines()
    assert "deprecated" not in _main(capsys, "hook", "status", "--json")[1]
    code, out, _ = _main(capsys, "hook", "uninstall", "--agent", "windsurf")
    assert code == EXIT_OK and said not in out


# --- What a replacement claims -------------------------------------------------------------------


def _installed(home):
    """A clean, a high-risk and a malicious extension, and a high-risk and a clean skill."""
    for name, files in (("clean", {"extension.js": CLEAN_JS}),
                        ("risky", {"extension.js": CLEAN_JS, **RISKY}),
                        ("malicious", {"extension.js": DECODE_EVAL_JS})):
        _extension(home / ".vscode" / "extensions", f"acme.{name}-1.0.0", _manifest(name), files)
    for name, files in (("risky-skill", RISKY), ("clean-skill", {"run.py": "print('hi')\n"})):
        skill = home / ".claude" / "skills" / name
        skill.mkdir(parents=True)
        (skill / "SKILL.md").write_text(f"---\nname: {name}\ndescription: Notes.\n---\nHi.\n",
                                        encoding="utf-8")
        for file, text in files.items():
            (skill / file).write_text(text, encoding="utf-8")


def _entries(path):
    return json.loads(path.read_text(encoding="utf-8"))["accepted"]


def test_guard_drafts_the_entries_inventory_drafts(fake_home, tmp_path, capsys):  # noqa: F811
    _installed(fake_home)
    old, new, default = (tmp_path / f"{n}.json" for n in ("old", "new", "default"))
    assert main(["inventory", "--write-accept", str(old)]) == EXIT_OK
    assert main(["guard", "--installed", "--block-on", "high", "--write-accept",
                 str(new)]) == EXIT_OK
    assert len(_entries(old)) == 3
    assert _entries(new) == _entries(old)
    # Why the replacement names --block-on: at its default, guard lets a high-risk extension pass.
    assert main(["guard", "--installed", "--write-accept", str(default)]) == EXIT_OK
    assert len(_entries(default)) == 2
