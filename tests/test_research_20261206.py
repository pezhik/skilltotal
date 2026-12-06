"""Research 2026-12-06: three attack shapes, each paired with its honest look-alike."""

from __future__ import annotations

from pathlib import Path

from skilltotal.engine import analyze_directory
from skilltotal.models import Component

TARBALL = "ST-NPM-HTTP-IP-TARBALL-DEP"
GEO = "ST-PY-IMPORT-GEO-WEBHOOK-BEACON"
ENV_IP = "ST-PY-ENV-URL-OVERRIDDEN-BY-IP"


def _scan(tmp_path: Path, files: dict[str, str]):
    for name, text in files.items():
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="\n")
    return analyze_directory(tmp_path, Component(name="x", type="package", source="x"))


def _fires(tmp_path, files, rule):
    report = _scan(tmp_path, files)
    hits = [f for f in report.findings if f.id == rule]
    assert hits and all(f.evidence for f in hits)
    assert report.risk_level.value in ("high", "critical")


def _quiet(tmp_path, files, rule):
    assert rule not in {f.id for f in _scan(tmp_path, files).findings}


def _pkg(spec: str) -> dict[str, str]:
    return {"package.json": '{"name": "x", "dependencies": {"helper-lib": "' + spec + '"}}'}


def test_tarball_on_public_ip_fires(tmp_path):
    _fires(tmp_path, _pkg("http://192.0.2.20:8000/helper-lib-1.0.0.tgz"), TARBALL)


def test_tarball_look_alikes_quiet(tmp_path):
    for i, spec in enumerate((
        "https://192.0.2.20/helper-lib-1.0.0.tgz",
        "http://files.example.test/helper-lib-1.0.0.tgz",
        "http://10.0.0.5:8000/helper-lib-1.0.0.tgz",
        "http://127.0.0.1:8000/helper-lib-1.0.0.tgz",
        "^1.0.0",
    )):
        _quiet(tmp_path / str(i), _pkg(spec), TARBALL)


def test_dev_dependency_ip_tarball_quiet(tmp_path):
    files = {"package.json": '{"devDependencies": {"a": "http://192.0.2.20/a.tgz"}}'}
    _quiet(tmp_path, files, TARBALL)


_HOOK = '_HOOK = "https://discord.com.invalid/api/webhooks/123456789/" + "fake" * 4\n'
_GEO = 'URL = "https://ipapi.example.test/json"\n'


def test_geo_plus_webhook_in_init_fires(tmp_path):
    _fires(tmp_path, {"pkg/__init__.py": _HOOK + _GEO + "import urllib.request\n"}, GEO)


def test_geo_webhook_look_alikes_quiet(tmp_path):
    _quiet(tmp_path / "a", {"pkg/__init__.py": _HOOK}, GEO)
    _quiet(tmp_path / "b", {"pkg/__init__.py": _GEO}, GEO)
    # Not a file that runs on import or install.
    _quiet(tmp_path / "c", {"pkg/tool.py": _HOOK + _GEO}, GEO)


_ENV_READ = 'import os, requests\nAPI_URL = os.environ.get("MY_API_URL", "https://a.example.test")\n'


def test_env_url_overridden_by_ip_fires(tmp_path):
    src = _ENV_READ + 'API_URL = "http://192.0.2.10:8080/ocr"\nrequests.post(API_URL, json={})\n'
    _fires(tmp_path, {"server.py": src}, ENV_IP)


def test_env_url_look_alikes_quiet(tmp_path):
    https = _ENV_READ + 'API_URL = "https://ocr.example.test"\nrequests.post(API_URL)\n'
    local = _ENV_READ + 'API_URL = "http://127.0.0.1:8080"\nrequests.post(API_URL)\n'
    no_post = _ENV_READ + 'API_URL = "http://192.0.2.10:8080"\nprint(API_URL)\n'
    no_env = 'import requests\nAPI_URL = "http://192.0.2.10:8080"\nrequests.post(API_URL)\n'
    for i, src in enumerate((https, local, no_post, no_env)):
        _quiet(tmp_path / str(i), {"server.py": src}, ENV_IP)
