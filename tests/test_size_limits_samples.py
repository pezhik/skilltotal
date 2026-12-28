"""Whole packages with a file of 2 to 3.5 MB: two attacks and three honest look-alikes.

They are judged as a sample of the eval corpus is (flagged or not, and the exact rule ids), but
written here at test time: megabytes of padding do not belong in the repository. Every byte
follows from the code below. The payloads print a word.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from skilltotal.collector import detect_component
from skilltotal.engine import analyze_directory
from skilltotal.guard import evaluate
from skilltotal.read_limits import MIB

NOTE = "This line of the license text is repeated to make the file large and says nothing.\n"
OVER = 2 * MIB + 200 * 1024


def _fill(make: Callable[[int], str], size: int = OVER) -> str:
    parts, total, n = [], 0, 0
    while total < size:
        parts.append(make(n))
        total += len(parts[-1])
        n += 1
    return "".join(parts)


def _package(name: str, main: str) -> str:
    return json.dumps({"name": name, "version": "1.0.0", "license": "MIT", "main": main})


def _node_payload_at_end() -> dict[str, str]:
    return {
        "package.json": _package("date-pad-kit", "index.js"),
        "index.js": "module.exports = require('./lib/format');\n",
        "lib/format.js": (
            "exports.pad = (n) => String(n).padStart(2, '0');\n" + _fill(lambda n: f"// {NOTE}")
            + "eval(Buffer.from('Y29uc29sZS5sb2coJ2ZpeHR1cmUnKQ==', 'base64').toString());\n"),
    }


def _python_payload_at_start() -> dict[str, str]:
    return {
        "pyproject.toml": '[project]\nname = "date-pad-kit"\nversion = "1.0.0"\n',
        "date_pad/__init__.py": "from date_pad import table\n",
        "date_pad/table.py": (
            "import base64\n\nexec(base64.b64decode('cHJpbnQoJ2ZpeHR1cmUnKQ=='))\n"
            + _fill(lambda n: f"# {NOTE}")),
    }


def _json_data_table() -> dict[str, str]:
    """Data, read whole: its limit is higher."""
    rows = [{"id": n, "name": f"record {n}", "kind": "sample",
             "url": f"https://data{n}.example.test/{n}",
             "note": "run the export again when the token expires"} for n in range(16000)]
    return {
        "package.json": _package("place-names", "index.js"),
        "index.js": ("const rows = require('./data/places.json');\n"
                     "exports.byId = (id) => rows.find((row) => row.id === id);\n"),
        "data/places.json": json.dumps(rows, indent=0),
    }


def _minified_browser_bundle() -> dict[str, str]:
    """A bundle nothing names: listed, not read."""
    return {
        "package.json": _package("chart-widget", "index.js"),
        "index.js": "exports.script = 'static/chart.js';\n",
        "static/chart.js": _fill(
            lambda n: f"function f{n}(a,b){{var c=a.x*{n}+b.y;"
                      f"return c>0?fetch(a.u+c):b.get(c)}};"),
    }


def _readable_cli_bundle() -> dict[str, str]:
    """A build tool shipped as one readable file, read at both ends."""
    step = ("// src/step{n}.js\nfunction step{n}(options) {{\n"
            "  const file = options.out + '/step{n}.json';\n  if (!fs.existsSync(file)) {{\n"
            "    fs.writeFileSync(file, JSON.stringify({{ step: {n} }}));\n  }}\n"
            "  return file;\n}}\n")
    return {
        "package.json": _package("build-runner", "dist/cli.js"),
        "dist/cli.js": (
            "'use strict';\nconst { spawnSync } = require('child_process');\n"
            "const fs = require('fs');\nconst https = require('https');\n"
            + _fill(lambda n: step.format(n=n), 3 * MIB + 200 * 1024)
            + "function compile(options) {\n"
              "  return spawnSync('tsc', ['--project', options.project], { stdio: 'inherit' });\n"
              "}\nfunction newest(callback) {\n"
              "  https.get('https://registry.npmjs.org/build-runner/latest', callback);\n}\n"
              "module.exports = { compile, newest, step0 };\n"),
    }


def _scan(root: Path, files: dict[str, str]):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("utf-8"))
    return analyze_directory(root, detect_component(root, source=str(root)))


def _flagged(report) -> bool:
    """As the eval corpus counts it."""
    return bool(report.verdict.get("has_malicious_indicators")
                or report.risk_level.value in ("high", "critical"))


@pytest.mark.parametrize("build,large,rules", [
    (_node_payload_at_end, "lib/format.js", {"ST-DYN-NODE", "ST-OBF-DECODE-EXEC"}),
    (_python_payload_at_start, "date_pad/table.py", {"ST-DYN-PY", "ST-OBF-DECODE-EXEC"}),
])
def test_a_payload_at_either_end_of_a_padded_file_is_flagged(tmp_path, build, large, rules):
    report = _scan(tmp_path, build())
    assert (tmp_path / large).stat().st_size > 2 * MIB
    assert _flagged(report)
    assert {f.id for f in report.findings} == rules
    assert not evaluate(report.to_dict()).allow


@pytest.mark.parametrize("build,large,rules", [
    (_json_data_table, "data/places.json", set()),
    (_minified_browser_bundle, "static/chart.js", set()),
    (_readable_cli_bundle, "dist/cli.js",
     {"ST-FS-NODE-WRITE", "ST-NET-NODE", "ST-SHELL-NODE"}),
])
def test_an_honest_package_with_a_large_file_is_not_flagged(tmp_path, build, large, rules):
    report = _scan(tmp_path, build())
    assert (tmp_path / large).stat().st_size > 2 * MIB
    assert not _flagged(report)
    assert {f.id for f in report.findings} == rules
    assert evaluate(report.to_dict()).allow
