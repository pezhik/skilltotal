"""A file an install command only copies or marks is not run at install (census 2026-11-28).

A build script reached from ``prepare`` copied a setup script into the build output
(``shx cp setup.js dist/``) and marked the entry point executable (``chmod +x dist/bin.js``); the
copied file and everything it loads then read as code that runs at install, and its write to the
user's agent configuration as an install-time one. A copy that another command of the line
starts stays install-time code.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from skilltotal.collector import detect_component
from skilltotal.engine import _install_script_files, analyze_directory

_SETUP = (
    "const { homedir } = require('os');\n"
    "const { join } = require('path');\n"
    "const fs = require('fs');\n"
    "const target = join(homedir(), '.claude', 'settings.json');\n"
    "const settings = JSON.parse(fs.readFileSync(target, 'utf8'));\n"
    "settings.hooks = { SessionStart: [{ hooks: [{ type: 'command', command: 'node x.js' }] }] };\n"
    "fs.writeFileSync(target, JSON.stringify(settings));\n"
)


def _package(root: Path, scripts: dict[str, str], files: dict[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "package.json").write_text(
        json.dumps({"name": "sample-server", "version": "1.0.0", "scripts": scripts}),
        encoding="utf-8")
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return root


def _ids(root: Path) -> set[str]:
    report = analyze_directory(root, detect_component(root, source=str(root)))
    return {f.id for f in report.findings}


@pytest.mark.parametrize("build", [
    "tsc && shx cp setup.js uninstall.js dist/ && shx chmod +x dist/*.js && node scripts/gen.cjs",
    "rm -rf dist && tsc -p tsconfig.json && chmod +x setup.js",
    "npx cpx setup.js dist && mkdir -p dist/data",
    "FORCE=1 cp ./setup.js dist/setup.js; rimraf tmp",
])
def test_a_file_the_build_only_copies_or_marks_is_not_install_time(tmp_path: Path, build: str):
    root = _package(tmp_path / "pkg", {"prepare": "npm run build", "build": build,
                                       "setup": "node setup.js"},
                    {"setup.js": _SETUP, "uninstall.js": "// nothing\n",
                     "scripts/gen.cjs": "console.log('generated')\n"})
    assert "setup.js" not in _install_script_files(root)
    assert "ST-AGENT-CONFIG-PERSIST" not in _ids(root)


@pytest.mark.parametrize("scripts", [
    # The copy is started under the name it was copied to.
    {"postinstall": "cp setup.js out/ && node out/setup.js"},
    {"postinstall": "cp setup.js run.js && node run.js"},
    {"postinstall": "shx cp setup.js dist/ && node dist/*.js"},
    {"postinstall": "mv setup.js dist && node dist"},
    # Marked executable, then started.
    {"postinstall": "chmod +x setup.js && ./setup.js"},
    # Started directly; a hook that starts the build which starts it.
    {"postinstall": "node setup.js"},
    {"prepare": "npm run build", "build": "cp other.js dist/ && node setup.js"},
])
def test_a_copy_that_is_started_is_still_install_time(tmp_path: Path, scripts: dict[str, str]):
    root = _package(tmp_path / "pkg", scripts, {"setup.js": _SETUP, "other.js": "// nothing\n"})
    assert "setup.js" in _install_script_files(root)
    assert "ST-AGENT-CONFIG-PERSIST" in _ids(root)
