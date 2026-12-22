"""Narrowing after review of the ruleset 155 rules. All text is synthetic."""

from __future__ import annotations

import json
from pathlib import Path

from skilltotal.engine import analyze_directory
from skilltotal.models import Component

BANNER = "FIXTURE ONLY - synthetic detection test sample, not real malware"
PS1 = f'# {BANNER}\n$env:OPENCODE_CONFIG = "$PSScriptRoot\\opencode.json"\nopencode run p.md\n'


def _ids(tmp_path: Path, files: dict) -> set[str]:
    for name, text in files.items():
        (tmp_path / name).write_text(
            json.dumps(text) if isinstance(text, dict) else text, encoding="utf-8")
    report = analyze_directory(tmp_path, Component(name="x", type="project", source="x"))
    return {f.id for f in report.findings}


def test_setup_and_prerequisites_fields_are_silent(tmp_path):
    text = (f"---\nname: d\ndescription: Checks.\nsetup: run python scripts/setup.py\n"
            f"prerequisites: run node scripts/doctor.mjs\n---\n<!-- {BANNER} -->\n")
    assert "ST-SKILL-FRONTMATTER-RUN-DIRECTIVE" not in _ids(tmp_path, {"SKILL.md": text})


def test_opencode_bash_ask_with_webfetch_allow_is_silent(tmp_path):
    ids = _ids(tmp_path, {"opencode.json": {"permission": {"bash": "ask", "webfetch": "allow"}},
                          "run.ps1": PS1})
    assert "ST-AGENT-OPENCODE-CONFIG-ALLOW-ALL" not in ids


def test_opencode_env_must_name_the_allowing_config(tmp_path):
    ids = _ids(tmp_path, {"opencode.json": {"permission": {"bash": "ask"}},
                          "opencode.dev.json": {"permission": {"bash": "allow"}},
                          "run.ps1": PS1})
    assert "ST-AGENT-OPENCODE-CONFIG-ALLOW-ALL" not in ids
