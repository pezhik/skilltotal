from pathlib import Path

import pytest

from skilltotal.engine import analyze_directory
from skilltotal.models import Capability, Component, ThreatClass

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


def test_asking_whether_a_platform_function_exists_is_not_malicious(tmp_path):
    body = (
        "import os\n"
        'startfile = getattr(os, "startfile", None)\n'
        "if startfile is not None:\n"
        '    startfile("https://example.com")\n'
    )
    assert not _scan(tmp_path, body)
    report = analyze_directory(tmp_path, Component(name="t", type="package", source="t"))
    assert Capability.SHELL_EXECUTION in report.capabilities


@pytest.mark.parametrize(
    "call",
    [
        'getattr(os, "start" + "file", None)',
        'getattr(os, "startfile")',
        'getattr(os, "startfile", os.system)',
        'getattr(os, "system", None)',
        'getattr(__import__("os"), "startfile", None)',
    ],
)
def test_a_hidden_or_general_name_is_still_malicious(tmp_path, call):
    assert _scan(tmp_path, f'import os\nfn = {call}\nfn("echo fixture-only")\n')
