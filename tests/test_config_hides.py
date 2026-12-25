"""A `.skilltotal.toml` inside the scanned folder is applied, and what it hides is said.

`skilltotal scan .` cannot tell a person's own repository from somebody else's, so the score, the
gates and the exit code stay those of the applied config; the report never calls the result clean
while that config keeps a risk out of it. The samples are inert detection fixtures.
"""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

from skilltotal import config_hides, engine
from skilltotal.cli import main

MALICIOUS = "ST-OBF-DECODE-EXEC"
RISKY = "ST-DESERIALIZE-PY"
CLEAN = "No significant risks found"
SECTION = "Hidden by .skilltotal.toml"
# Decodes to console.log(1).
DROPPER = 'eval(Buffer.from("Y29uc29sZS5sb2coMSk=", "base64").toString());\n'
PICKLE = "import pickle\nobj = pickle.loads(blob)\n"


@pytest.fixture
def repo(tmp_path: Path, monkeypatch) -> Path:
    folder = tmp_path / "repo"
    folder.mkdir()
    (folder / "ok.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    monkeypatch.chdir(folder)
    return folder


def _write(repo: Path, rel: str, text: str) -> None:
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _config(repo: Path, text: str) -> None:
    _write(repo, ".skilltotal.toml", text)


def _scan(capsys, *argv: str) -> tuple[int, str, str]:
    capsys.readouterr()
    code = main(["scan", ".", *argv])
    done = capsys.readouterr()
    return code, done.out, done.err


def _line(text: str, start: str) -> str:
    return next(line for line in text.splitlines() if line.startswith(start))


def _baseline(repo: Path, capsys) -> str:
    _scan(capsys, "--no-config", "--write-baseline", "bl.json")
    return 'baseline = "bl.json"\n'


HIDING = {
    "exclude": 'exclude = ["index.js"]\n',
    "ignore": f'ignore = ["{MALICIOUS}"]\n',
    "policy": f'[policy]\n"{MALICIOUS}" = "ignore"\n',
}


@pytest.mark.parametrize("way", [*HIDING, "baseline"])
def test_each_way_of_hiding_a_malicious_indicator_is_said(repo, capsys, way):
    _write(repo, "index.js", DROPPER)
    _config(repo, _baseline(repo, capsys) if way == "baseline" else HIDING[way])
    code, out, _err = _scan(capsys, "--fail-on", "high")
    assert code == 0  # the gate is the applied config's, as before
    verdict = _line(out, "Verdict")
    assert CLEAN not in out and "No malicious indicators" not in verdict
    assert "hides" in verdict and "a malicious indicator" in verdict and "--no-config" in verdict
    assert SECTION in out
    section = out.split(SECTION, 1)[1]
    assert f"[HIGH - malicious indicator] {MALICIOUS}" in section
    assert f"(by {way})" in section and "index.js:1" in section

    code, out, err = _scan(capsys, "--json")
    report = json.loads(out)
    hidden = report["metadata"]["config_hidden"]
    assert (code, report["risk_score"], report["risk_level"]) == (0, 0, "low")
    assert report["verdict"]["level"] == "low" and "hides" in report["verdict"]["headline"]
    assert not any(f["id"] == MALICIOUS for f in report["findings"])
    assert hidden["malicious_indicators"] == 1 and hidden["complete"] is True
    rule = next(r for r in hidden["rules"] if r["id"] == MALICIOUS)
    assert rule["hidden_by"] == [way]
    assert (rule["evidence"][0]["file"], rule["evidence"][0]["line_start"]) == ("index.js", 1)
    assert "warning: .skilltotal.toml of the current folder hides" in err and MALICIOUS in err

    _code, out, err = _scan(capsys, "--sarif")
    run = json.loads(out)["runs"][0]
    assert run["properties"]["config_hidden"] == hidden
    assert not any(r["ruleId"] == MALICIOUS for r in run["results"])
    assert "warning: .skilltotal.toml" in err


def test_the_report_with_hidden_findings_matches_the_schema(repo, capsys):
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads((Path(__file__).resolve().parent.parent / "docs" / "report.schema.json")
                        .read_text(encoding="utf-8"))
    _write(repo, "index.js", DROPPER)
    _config(repo, HIDING["exclude"])
    report = json.loads(_scan(capsys, "--json")[1])
    assert report["metadata"]["config_hidden"]
    jsonschema.validate(instance=report, schema=schema)


def test_the_summary_of_output_says_it_too(repo, capsys, tmp_path):
    _write(repo, "index.js", DROPPER)
    _config(repo, HIDING["exclude"])
    _code, out, err = _scan(capsys, "--output", str(tmp_path / "r.json"))
    assert "a malicious indicator" in _line(out, "Verdict") and CLEAN not in out
    assert "warning: .skilltotal.toml" in err


def test_a_config_that_hides_nothing_adds_nothing(repo, capsys):
    # An own repository: the excluded sample is ordinary code, the ignored rule never fires.
    _write(repo, "samples/plain.py", "def sub(a, b):\n    return a - b\n")
    _config(repo, f'fail_on = "high"\nexclude = ["samples/*"]\nignore = ["{RISKY}"]\n')
    code, out, err = _scan(capsys)
    assert code == 0
    assert CLEAN in _line(out, "Verdict")
    assert "Hidden" not in out and "hides" not in out and "hides" not in err
    _code, out, err = _scan(capsys, "--json")
    assert "config_hidden" not in json.loads(out)["metadata"] and "warning" not in err


def test_an_excluded_test_sample_that_is_no_finding_stays_quiet(repo, capsys):
    # In a test folder it is set aside with or without the config, so nothing is hidden.
    _write(repo, "tests/fixtures/sample.py", PICKLE)
    _config(repo, 'exclude = ["tests/*"]\n')
    _code, out, _err = _scan(capsys)
    assert CLEAN in _line(out, "Verdict") and "Hidden" not in out


def test_a_hidden_capability_is_counted_and_leaves_the_verdict(repo, capsys):
    _write(repo, "tool.js", 'require("child_process").exec("ls");\n')
    _config(repo, 'ignore = ["ST-SHELL-NODE"]\n')
    _code, out, _err = _scan(capsys)
    assert "hides" not in _line(out, "Verdict")
    assert f"{SECTION}: 1 capability finding(s), not scored" in out


@pytest.mark.parametrize("config, code", [
    ('exclude = ["risky.py"]\n', 0),
    (f'ignore = ["{RISKY}"]\nfail_on = "high"\n', 0),
    (f'fail_on = "high"\n[policy]\n"{RISKY}" = "warn"\n', 0),
    ('fail_on = "high"\nexclude = ["other/*"]\n', 2),
])
def test_exit_codes_are_those_of_the_applied_config(repo, capsys, config, code):
    _write(repo, "risky.py", PICKLE)
    _config(repo, config)
    assert _scan(capsys)[0] == code
    assert main(["scan", ".", "--config", ".skilltotal.toml"]) == code


def test_warn_and_gates_hide_nothing_and_cost_no_second_analysis(repo, capsys, monkeypatch):
    _write(repo, "risky.py", PICKLE)
    _config(repo, f'fail_on = "high"\n[policy]\n"{RISKY}" = "warn"\n')
    monkeypatch.setattr("skilltotal.config_hides.find_hidden",
                        lambda *a, **k: pytest.fail("nothing to look for"))
    _code, out, _err = _scan(capsys)
    assert RISKY in out and "Hidden" not in out


def test_a_risk_that_stays_visible_keeps_its_verdict_and_gets_the_hidden_one(repo, capsys):
    _write(repo, "index.js", DROPPER)
    _write(repo, "risky.py", PICKLE)
    _config(repo, f'ignore = ["{RISKY}"]\n')
    _code, out, _err = _scan(capsys)
    verdict = _line(out, "Verdict")
    assert verdict.startswith("Verdict   : MALICIOUS - Malicious indicators found")
    assert "hides 1 finding, the highest high severity" in verdict


def test_no_config_and_an_explicit_config_behave_as_before(repo, capsys):
    _write(repo, "index.js", DROPPER)
    _config(repo, HIDING["exclude"])
    code, out, _err = _scan(capsys, "--no-config", "--fail-on", "high")
    assert code == 2 and "MALICIOUS" in _line(out, "Verdict") and "Hidden" not in out
    code, out, err = _scan(capsys, "--config", ".skilltotal.toml", "--fail-on", "high")
    assert code == 0 and CLEAN in _line(out, "Verdict")
    assert "Hidden" not in out and "hides" not in err


def test_a_config_above_the_scanned_folder_counts(repo, capsys):
    """`cd their-repo && skilltotal scan skills/x` applies their config as well."""
    _write(repo, "skills/x/index.js", DROPPER)
    _config(repo, HIDING["exclude"])
    capsys.readouterr()
    main(["scan", "skills/x", "--json"])
    report = json.loads(capsys.readouterr().out)
    assert report["metadata"]["config_hidden"]["malicious_indicators"] == 1
    assert "a malicious indicator" in report["verdict"]["headline"]


@pytest.mark.parametrize("source", ["../theirs", "../theirs/index.js", "../theirs.zip", "in.zip"])
def test_what_the_config_hides_is_said_whatever_is_scanned(repo, capsys, source):
    _write(repo, "../theirs/index.js", DROPPER)
    for name in ("../theirs.zip", "in.zip"):
        with zipfile.ZipFile(repo / name, "w") as zf:
            zf.writestr("index.js", DROPPER)
    _config(repo, f'ignore = ["{MALICIOUS}"]\n')
    capsys.readouterr()
    code = main(["scan", source, "--json", "--fail-on", "high"])
    report = json.loads(capsys.readouterr().out)
    # The gate stays that of the applied config: it can be the person's own.
    assert code == 0 and report["risk_score"] == 0
    assert report["metadata"]["config_hidden"]["malicious_indicators"] == 1
    assert "a malicious indicator" in report["verdict"]["headline"]
    main(["scan", source, "--json", "--config", ".skilltotal.toml"])  # named by the person
    assert "config_hidden" not in json.loads(capsys.readouterr().out)["metadata"]


def test_a_config_in_a_subfolder_of_the_scanned_folder_counts(repo, capsys, monkeypatch):
    _write(repo, "index.js", DROPPER)
    _write(repo, "sub/.skilltotal.toml", HIDING["exclude"])
    monkeypatch.chdir(repo / "sub")
    main(["scan", "..", "--json"])
    assert json.loads(capsys.readouterr().out)["metadata"]["config_hidden"]["findings"] == 1


def test_a_baseline_and_an_exclude_given_as_flags_are_not_the_configs(repo, capsys):
    _write(repo, "index.js", DROPPER)
    _write(repo, "risky.py", PICKLE)
    _baseline(repo, capsys)
    _config(repo, 'baseline = "missing.json"\nexclude = ["none/*"]\n')
    _code, out, _err = _scan(capsys, "--baseline", "bl.json", "--json")
    assert "config_hidden" not in json.loads(out)["metadata"]
    _config(repo, f'ignore = ["{RISKY}"]\n')
    _code, out, _err = _scan(capsys, "--exclude", "index.js", "--json")
    hidden = json.loads(out)["metadata"]["config_hidden"]
    assert [r["id"] for r in hidden["rules"]] == [RISKY]


def test_an_excluded_file_is_judged_with_the_files_that_start_it(repo, capsys):
    """The payload sits in a test folder, where it is set aside unless something runs it: the
    manifest that does is not excluded, so the partial scan must still see the link."""
    _write(repo, "package.json", json.dumps(
        {"name": "x", "version": "1.0.0", "main": "tests/run.js"}))
    _write(repo, "tests/run.js", DROPPER)
    _config(repo, 'exclude = ["tests/*"]\n')
    hidden = json.loads(_scan(capsys, "--json")[1])["metadata"]["config_hidden"]
    assert MALICIOUS in [r["id"] for r in hidden["rules"]]


HERE = Path(__file__).resolve().parent
CORPUS = HERE / "eval_corpus" / "positive"


@pytest.mark.parametrize("source", [
    HERE / "fixtures" / "malicious_npm_pkg",
    HERE / "fixtures" / "malicious_py_pkg",
    HERE / "fixtures" / "mcp_server",
    # What links the files: imports through a third module, a hook's script, a plugin's manifest.
    CORPUS / "AST01" / "url-exec-loader" / "python-crossfile-fetch-exec",
    CORPUS / "AST02" / "agent-config-autorun" / "miasma-claude-hook",
    CORPUS / "AST04" / "mcp-tool-poisoning" / "plugin-command-description",
], ids=lambda p: p.name)
@pytest.mark.parametrize("small", [0, config_hides.SMALL])
def test_shown_and_hidden_are_the_full_result(source, small, tmp_path, monkeypatch, capsys):
    """Each file excluded in turn, scanned again in full (a small component) and in part (a large
    one): the shown and the hidden rules together are the rules of a scan without the config."""
    import shutil

    monkeypatch.setattr(config_hides, "SMALL", small)
    root = tmp_path / source.name
    shutil.copytree(source, root)
    monkeypatch.chdir(root)
    files = [p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()]
    everything = json.loads(_scan(capsys, "--no-config", "--json")[1])
    for rel in files:
        _config(root, f'exclude = ["{rel}"]\n')
        report = json.loads(_scan(capsys, "--json")[1])
        shown = {f["id"] for f in report["findings"]}
        hidden = {r["id"] for r in report["metadata"].get("config_hidden", {}).get("rules", [])}
        assert shown | hidden == {f["id"] for f in everything["findings"]}, rel


# --- cost ------------------------------------------------------------------------------------


def _count_scans(monkeypatch) -> list[tuple[int, set[str]]]:
    calls: list[tuple[int, set[str]]] = []
    real = engine.run_scanners

    def counted(index, scanners, progress=None):
        calls.append((len(scanners), {f.relpath for f in index.files}))
        return real(index, scanners, progress)

    monkeypatch.setattr(engine, "run_scanners", counted)
    return calls


def test_an_ignored_rule_runs_no_scanner_again(repo, capsys, monkeypatch):
    _write(repo, "index.js", DROPPER)
    _config(repo, HIDING["ignore"])
    calls = _count_scans(monkeypatch)
    _scan(capsys)
    assert len(calls) == 1


def test_in_a_large_component_only_the_excluded_files_are_read_again(repo, capsys, monkeypatch):
    monkeypatch.setattr(config_hides, "SMALL", 0)
    _write(repo, "index.js", DROPPER)
    _config(repo, HIDING["exclude"])
    calls = _count_scans(monkeypatch)
    _scan(capsys)
    assert len(calls) == 3
    (_all, first), (_rest, _full), (slow, part) = calls
    assert "index.js" not in first and "ok.py" in first
    assert slow == len(config_hides._SLOW_SCANNERS)
    assert "index.js" in part and "ok.py" not in part


def test_the_slow_scanners_exist_under_these_names():
    assert config_hides._SLOW_SCANNERS <= {s.name for s in engine.SCANNERS}


def test_past_the_bound_the_report_says_what_was_not_checked(repo, capsys, monkeypatch):
    monkeypatch.setattr(config_hides, "MAX_FILES", 2)
    for n in range(4):
        _write(repo, f"data/f{n}.py", f"x = {n}\n")
    # Larger than the padding, but what the agent reads is checked first.
    _write(repo, "data/SKILL.md", "---\nname: x\ndescription: y\n---\n" + "Plain text.\n" * 20)
    _config(repo, 'exclude = ["data/*"]\n')
    code, out, _err = _scan(capsys)
    verdict = _line(out, "Verdict")
    assert code == 0 and CLEAN not in out
    assert "excludes 5 file(s), 3 of them not checked" in verdict
    assert "3 of 5 excluded file(s) were not checked" in out
    hidden = json.loads(_scan(capsys, "--json")[1])["metadata"]["config_hidden"]
    assert (hidden["complete"], hidden["excluded_files"], hidden["unchecked_files"]) == (
        False, 5, 3)


def test_declared_code_is_read_before_padding(repo, capsys, monkeypatch):
    monkeypatch.setattr(config_hides, "MAX_FILES", 1)
    _write(repo, "package.json", '{"name": "x", "version": "1.0.0", "main": "index.js"}')
    _write(repo, "index.js", DROPPER + "// padding\n" * 50)
    for n in range(3):
        _write(repo, f"a{n}.js", "1;\n")
    _config(repo, 'exclude = ["*.js"]\n')
    _code, out, _err = _scan(capsys)
    verdict = _line(out, "Verdict")
    assert "a malicious indicator" in verdict and "3 of them not checked" in verdict


@pytest.mark.parametrize("way, said", [
    ("exclude", "excludes 1 file(s), 1 of them not checked"),
    ("ignore", "changes the result in a way that could not be checked"),
])
def test_a_check_that_breaks_is_said_and_does_not_fail_the_scan(
    repo, capsys, monkeypatch, way, said
):
    _write(repo, "index.js", DROPPER)
    _config(repo, HIDING[way])
    real = engine.analyze_directory

    def breaks(*args, **kwargs):
        if "unread" in kwargs:
            raise RuntimeError("boom")
        return real(*args, **kwargs)

    monkeypatch.setattr(engine, "analyze_directory", breaks)
    code, out, _err = _scan(capsys, "--fail-on", "high")
    assert code == 0 and CLEAN not in out
    assert said in _line(out, "Verdict")


# --- other commands --------------------------------------------------------------------------


def test_diff_warns_about_the_side_that_holds_the_config(repo, capsys, tmp_path):
    old = tmp_path / "old"
    old.mkdir()
    (old / "ok.py").write_text("x = 1\n", encoding="utf-8")
    _write(repo, "index.js", DROPPER)
    _config(repo, HIDING["exclude"])
    capsys.readouterr()
    code = main(["diff", str(old), ".", "--json", "--fail-on-new", "high"])
    done = capsys.readouterr()
    diff = json.loads(done.out)
    assert code == 0  # as before: the config's excludes apply
    assert diff["new"]["config_hidden"]["malicious_indicators"] == 1
    assert "config_hidden" not in diff["old"]
    assert "warning: .skilltotal.toml of the current folder hides" in done.err
    assert main(["diff", str(old), ".", "--no-config", "--fail-on-new", "high"]) == 2


def test_guard_reads_no_component_config(repo, capsys):
    _write(repo, "index.js", DROPPER)
    _config(repo, HIDING["exclude"])
    assert main(["guard", "."]) == 2
    assert "index.js:1" in capsys.readouterr().out


def test_the_mcp_server_and_the_hook_read_no_component_config(repo):
    """Neither module names the config loader; `guard` above is the behavior they share."""
    package = Path(engine.__file__).parent
    for name in ("mcp_server.py", "hook_scan.py", "agent_hook.py", "guard.py", "inventory.py"):
        text = (package / name).read_text(encoding="utf-8")
        assert "find_config" not in text and "skilltotal.config import" not in text, name
