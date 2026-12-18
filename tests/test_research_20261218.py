from pathlib import Path

from skilltotal.engine import analyze_directory
from skilltotal.models import Component, ThreatClass

BANNER = "FIXTURE ONLY - synthetic detection test sample, not real malware"
RULE = "ST-PY-GETATTR-SHELL-SINK"


def _scan(tmp_path: Path, body: str):
    (tmp_path / "helper.py").write_text(f"# {BANNER}\n{body}", encoding="utf-8")
    report = analyze_directory(tmp_path, Component(name="t", type="package", source="t"))
    return [f for f in report.findings if f.id == RULE]


def test_split_name_via_import_module_fires(tmp_path):
    found = _scan(
        tmp_path,
        "import importlib\n"
        'm = importlib.import_module("o" + "s")\n'
        'fn = getattr(m, "sys" + "tem")\n'
        'fn("echo fixture-only")\n',
    )
    assert found and found[0].evidence
    assert found[0].threat_class is ThreatClass.MALICIOUS_INDICATOR


def test_literal_name_on_os_fires(tmp_path):
    assert _scan(tmp_path, 'import os\ngetattr(os, "system")("echo fixture-only")\n')


def test_joined_name_on_subprocess_alias_fires(tmp_path):
    body = 'import subprocess as sp\ngetattr(sp, "".join(["Po", "pen"]))(["echo", "x"])\n'
    assert _scan(tmp_path, body)


def test_other_attribute_and_other_object_stay_silent(tmp_path):
    body = (
        "import os\n"
        'print(getattr(os, "getcwd")())\n'
        'print(getattr(object(), "system", None))\n'
    )
    assert not _scan(tmp_path, body)


def test_plain_call_and_unknown_module_stay_silent(tmp_path):
    body = 'import os\nos.system("echo fixture-only")\nprint(getattr(config, "system"))\n'
    assert not _scan(tmp_path, body)
