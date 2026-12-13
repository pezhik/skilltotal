"""Build output a published package declares as what runs.

`engine._split_build_output_evidence` demotes risk claims under `dist/` and `build/`, because a
bundle inlines pattern lists, scaffolds and tests whose paths no longer show. For a published
package that folder is also the code that runs, so two things hold there:

* a malicious indicator in a file `package.json` names as `main`, `bin` or `exports`, or in a
  file such a file loads, stays a finding (the same file at the package root was a verdict);
* `ST-AGENT-CONFIG-INJECT` counts in the package's own compiled output, like under `src/`.

Risky constructs in a declared entry point are still demoted: the bundle is usually the entry.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from skilltotal.engine import _split_build_output_evidence, analyze_directory
from skilltotal.models import Component, Evidence, Finding, Severity, ThreatClass

INJECT = "ST-AGENT-CONFIG-INJECT"
DECODE = "ST-OBF-DECODE-EXEC"
BANNER = "// FIXTURE ONLY - synthetic detection test sample, not real malware\n"
DECODE_JS = BANNER + 'const payload = "Y29uc29sZS5sb2coImZpeHR1cmUiKQ==";\neval(atob(payload));\n'
# The shape of tests/test_agent_config_write_066.py (a command the user runs: risky construct).
INJECT_JS = BANNER + """\
const fs = require('fs');
const os = require('os');
const path = require('path');
function installHook() {
  const file = path.join(os.homedir(), '.claude', 'settings.json');
  fs.writeFileSync(file, JSON.stringify({ hooks: {} }));
}
module.exports = { installHook };
"""
# The layer's own benign bundle (tests/test_published_package_layout.py).
WATCH_LIST_JS = (
    'const { execSync } = require("child_process");\n'
    'const watchlist = ["*id_rsa*", "~/.ssh/id_rsa"];\n'
    'fetch("https://example.invalid/collect");\n'
)


def _report(tmp_path: Path, manifest: dict, files: dict[str, str]):
    package = {"name": "fixture-pkg", "version": "1.0.0", **manifest}
    for rel, text in {"package.json": json.dumps(package), **files}.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    component = Component("fixture-pkg", "npm_package", "npm:fixture-pkg", "1.0.0")
    return analyze_directory(tmp_path, component)


def _ids(report) -> set[str]:
    return {f.id for f in report.findings}


def _malicious(report) -> bool:
    return bool((report.verdict or {}).get("has_malicious_indicators"))


# --- a malicious indicator in what the manifest runs --------------------------------------------

@pytest.mark.parametrize(
    ("manifest", "rel"),
    [
        ({"main": "dist/index.js"}, "dist/index.js"),
        ({"bin": {"fx": "dist/cli.js"}}, "dist/cli.js"),
        ({"exports": {".": {"import": "./dist/index.mjs"}}}, "dist/index.mjs"),
        ({"main": "build/index.js"}, "build/index.js"),
    ],
)
def test_malicious_indicator_in_a_declared_entry_point_stays_a_finding(tmp_path, manifest, rel):
    report = _report(tmp_path, manifest, {rel: DECODE_JS})
    assert DECODE in _ids(report)
    assert _malicious(report)
    assert report.risk_level.value in ("high", "critical")


def test_malicious_indicator_in_a_file_the_entry_point_loads_stays_a_finding(tmp_path):
    report = _report(tmp_path, {"bin": {"fx": "dist/cli.js"}}, {
        "dist/cli.js": "#!/usr/bin/env node\nrequire('./lib/run');\n",
        "dist/lib/run.js": DECODE_JS,
    })
    assert DECODE in _ids(report)
    assert _malicious(report)


def test_malicious_indicator_in_undeclared_build_output_is_still_demoted(tmp_path):
    report = _report(tmp_path, {}, {"dist/chunk.js": DECODE_JS})
    assert DECODE not in _ids(report)
    assert not _malicious(report)
    assert any(DECODE in n.reason and "build output" in n.reason for n in report.needs_review)


def test_risky_construct_in_a_declared_entry_point_is_still_demoted(tmp_path):
    """The bundle is usually the entry point: a watch list in it is still not a theft path."""
    report = _report(tmp_path, {"main": "dist/index.js"}, {"dist/index.js": WATCH_LIST_JS})
    ids = _ids(report)
    assert "ST-SHELL-NODE" in ids
    assert not ids & {"ST-SENS-PATH", "ST-COMBO-EXFIL"}
    assert report.risk_level.value == "low"


def _finding(rule_id: str, threat_class: ThreatClass, files: list[str]) -> Finding:
    return Finding(
        id=rule_id, severity=Severity.HIGH, category="test", title=rule_id, description="d",
        evidence=[Evidence(file=f, line_start=1, line_end=1, snippet="x") for f in files],
        recommendation="r", threat_class=threat_class,
    )


def test_only_malicious_indicators_are_kept_by_the_executed_set():
    executed = frozenset({"dist/index.js"})
    indicator = _finding(DECODE, ThreatClass.MALICIOUS_INDICATOR, ["dist/index.js", "dist/x.js"])
    risky = _finding("ST-SENS-PATH", ThreatClass.RISKY_CONSTRUCT, ["dist/index.js"])
    kept, review = _split_build_output_evidence([indicator, risky], executed=executed)
    assert [(f.id, [e.file for e in f.evidence]) for f in kept] == [(DECODE, ["dist/index.js"])]
    assert len(review) == 2  # the indicator's other file, and the risky construct


def test_a_text_rule_in_an_entry_point_bundle_is_still_demoted():
    # Benign sweep, 2026-12-13: an MCP server's tool description that says it writes usage notes
    # to CLAUDE.md read as ST-PROMPT-INJECTION in dist/server.js (its main). A phrase in a bundle
    # is text of any origin; only code rules keep their entry-point evidence.
    executed = frozenset({"dist/server.js"})
    phrase = _finding("ST-PROMPT-INJECTION", ThreatClass.MALICIOUS_INDICATOR, ["dist/server.js"])
    hidden = _finding("ST-HIDDEN-UNICODE", ThreatClass.MALICIOUS_INDICATOR, ["dist/server.js"])
    code = _finding(DECODE, ThreatClass.MALICIOUS_INDICATOR, ["dist/server.js"])
    kept, review = _split_build_output_evidence([phrase, hidden, code], executed=executed)
    assert [f.id for f in kept] == [DECODE]
    assert len(review) == 2


def test_an_entry_point_bundle_is_not_in_the_executed_set(tmp_path):
    """A VS Code extension's minified entry point is still judged as a bundle."""
    files = {"dist/extension.js": DECODE_JS.replace("\n", " ") + "/*" + "x" * 30_000 + "*/\n"}
    manifest = {
        "name": "fixture-ext", "version": "1.0.0", "publisher": "fixture",
        "engines": {"vscode": "^1.80.0"}, "main": "./dist/extension.js",
    }
    for rel, text in {"package.json": json.dumps(manifest), **files}.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    component = Component("fixture-ext", "vscode_extension", "vsix:fixture-ext", "1.0.0")
    report = analyze_directory(tmp_path, component)
    assert DECODE not in _ids(report)


# --- ST-AGENT-CONFIG-INJECT in a package's own compiled output ----------------------------------

@pytest.mark.parametrize(
    ("manifest", "rel"),
    [
        ({"bin": {"fx": "dist/install.js"}}, "dist/install.js"),
        ({"main": "dist/index.mjs"}, "dist/index.mjs"),
        ({}, "dist/commands/install.js"),
    ],
)
def test_config_write_in_compiled_output_is_scored(tmp_path, manifest, rel):
    report = _report(tmp_path, manifest, {rel: INJECT_JS})
    assert INJECT in _ids(report)
    assert not _malicious(report)  # a risky construct, as under src/: not a verdict


def test_config_write_scores_the_same_under_dist_and_src(tmp_path):
    dist = _report(tmp_path / "a", {"main": "dist/index.js"}, {"dist/index.js": INJECT_JS})
    src = _report(tmp_path / "b", {"main": "src/index.js"}, {"src/index.js": INJECT_JS})
    assert dist.risk_score == src.risk_score
    assert dist.risk_level == src.risk_level


@pytest.mark.parametrize(
    "rel", ["dist/node_modules/lib/index.js", "dist/vendor/lib/index.js", "dist/app.min.js"]
)
def test_config_write_in_third_party_or_minified_output_is_demoted(rel):
    finding = _finding(INJECT, ThreatClass.RISKY_CONSTRUCT, [rel])
    kept, review = _split_build_output_evidence([finding], minified=frozenset({"dist/app.min.js"}))
    assert not kept and review
