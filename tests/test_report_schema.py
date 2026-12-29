"""Contract guard: every report must validate against docs/report.schema.json.

This locks the engine<->consumer (web app) contract. A change to Report.to_dict() that is
not reflected in the schema breaks this test, forcing a deliberate schema + version bump.
"""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema  # a dev dependency: missing, the contract test fails rather than skips
import pytest

from skilltotal import REPORT_SCHEMA_VERSION, RULESET_VERSION
from skilltotal.engine import analyze
from tests.conftest import analyze_fixture

SCHEMA_PATH = Path(__file__).resolve().parent.parent / "docs" / "report.schema.json"
FIXTURES = [
    "malicious_npm_pkg",
    "malicious_py_pkg",
    "mcp_server",
    "prompt_injection",
    "clean_pkg",
]


def _schema() -> dict:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def test_schema_is_valid_jsonschema():
    jsonschema.Draft202012Validator.check_schema(_schema())


@pytest.mark.parametrize("name", FIXTURES)
def test_report_validates_against_schema(name):
    report = analyze_fixture(name).to_dict()
    jsonschema.validate(instance=report, schema=_schema())


def test_a_report_with_a_baseline_from_a_config_validates(tmp_path, capsys):
    # Schema 1.9: metadata.baseline, metadata.baseline_suppressed_count and
    # metadata.config_applied.baseline.
    from skilltotal.cli import main

    root = Path(__file__).resolve().parent / "fixtures" / "malicious_npm_pkg"
    main(["scan", str(root), "--write-baseline", str(tmp_path / "bl.json"), "--no-config"])
    config = tmp_path / ".skilltotal.toml"
    config.write_text('baseline = "bl.json"\n', encoding="utf-8")
    capsys.readouterr()
    main(["scan", str(root), "--json", "--config", str(config)])
    report = json.loads(capsys.readouterr().out)
    assert report["metadata"]["config_applied"]["baseline"] == "bl.json"
    assert report["metadata"]["baseline_suppressed_count"] > 0
    assert report["metadata"]["baseline"] == str(tmp_path / "bl.json")
    jsonschema.validate(instance=report, schema=_schema())


def test_a_report_whose_baseline_hides_a_malicious_indicator_validates(tmp_path, capsys):
    # Schema 1.10: metadata.baseline_suppressed_malicious.
    from skilltotal.cli import main

    root = tmp_path / "pkg"
    root.mkdir()
    # A decode-and-eval dropper (inert payload: console.log(1)), a malicious indicator.
    (root / "index.js").write_text(
        'eval(Buffer.from("Y29uc29sZS5sb2coMSk=", "base64").toString());\n', encoding="utf-8"
    )
    baseline = tmp_path / "bl.json"
    main(["scan", str(root), "--write-baseline", str(baseline), "--no-config"])
    capsys.readouterr()
    main(["scan", str(root), "--json", "--baseline", str(baseline), "--no-config"])
    report = json.loads(capsys.readouterr().out)
    assert report["metadata"]["baseline_suppressed_malicious"]
    jsonschema.validate(instance=report, schema=_schema())


def test_a_report_with_large_files_and_one_of_1_76_validate(tmp_path):
    # Schema 1.16: needs_review.large_files, absent in every older report.
    (tmp_path / "index.js").write_text("module.exports = 1;\n", encoding="utf-8")
    (tmp_path / "words.txt").write_text("word\n" * 500_000, encoding="utf-8")
    report = analyze(str(tmp_path)).to_dict()
    [note] = [n for n in report["needs_review"] if "large_files" in n]
    assert note["large_files"] == {
        "files": [{"file": "words.txt", "size_bytes": (tmp_path / "words.txt").stat().st_size}],
        "more": 0}
    jsonschema.validate(instance=report, schema=_schema())
    del note["large_files"]
    report["metadata"].update(schema_version="1.15", skilltotal_version="1.76.0")
    jsonschema.validate(instance=report, schema=_schema())


def test_metadata_carries_contract_versions():
    meta = analyze_fixture("malicious_npm_pkg").to_dict()["metadata"]
    assert meta["schema_version"] == REPORT_SCHEMA_VERSION
    assert meta["ruleset_version"] == RULESET_VERSION
    assert "skilltotal_version" in meta
