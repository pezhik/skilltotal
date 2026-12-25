"""The minimum release age of `guard` (--min-age) and of the install hook ([policy] min_age).

Registries are stand-ins that record every request; nothing here uses the network. Dates are built
from the clock, so a release is always "3 days old" whenever the suite runs.
"""

from __future__ import annotations

import io
import json
import random
import re
import threading
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import skilltotal.cli as cli
from skilltotal import collector, config
from skilltotal.accept import AcceptError, Applied, load_accept
from skilltotal.agent_hook import hook_response
from skilltotal.cli import EXIT_ERROR, EXIT_FAIL_ON_HIGH, EXIT_OK, main
from skilltotal.release_age import (
    ACCEPTED,
    FUTURE,
    NO_ANSWER,
    NO_DATE,
    NO_REGISTRY,
    NO_RELEASE,
    NOT_READ,
    OLD_ENOUGH,
    TOO_NEW,
    UNKNOWN,
    judge,
    parse_age,
)
from tests.test_collector_marketplaces import _ovsx_doc, _vsix
from tests.test_collector_packages import _tgz, _zip

WEEK = timedelta(days=7)
NOW = datetime(2026, 12, 25, 12, tzinfo=timezone.utc)
# Decode-and-execute, an inert detection fixture: a string for the scanner, never run.
EVAL_JS = b'eval(atob("Y29uc29sZS5sb2coMSk="));\n'


def _ago(**span) -> str:
    when = datetime.now(timezone.utc) - timedelta(**span)
    return when.strftime("%Y-%m-%dT%H:%M:%S.123Z")


# ------------------------------------------------------------------ the rule itself


@pytest.mark.parametrize("text, expected", [
    ("7d", WEEK), ("48h", timedelta(days=2)), ("2w", timedelta(days=14)), ("0d", timedelta(0)),
])
def test_an_age_is_a_number_and_a_unit(text, expected):
    assert parse_age(text) == expected


@pytest.mark.parametrize("text", [
    "", "7", "d", "-7d", "+7d", "1.5d", "7 d", " 7d", "7d\n", "7D", "7m", "7y", "1d12h", "99999d",
    "\u0667d", "seven", "P7D",
])
def test_anything_else_is_not_an_age(text):
    with pytest.raises(ValueError, match="whole number and a unit"):
        parse_age(text)


@pytest.mark.parametrize("published, status", [
    ("2026-12-18T12:00:01Z", TOO_NEW),      # a second short of seven days
    ("2026-12-18T12:00:00Z", OLD_ENOUGH),   # exactly seven days
    ("2026-12-18T11:59:59Z", OLD_ENOUGH),
    ("2026-12-18T14:00:00+02:00", OLD_ENOUGH),
    ("2026-12-18T12:00:00.97Z", OLD_ENOUGH),       # two digits: the VS Marketplace writes them
    ("2026-12-18T12:00:00.1234567Z", OLD_ENOUGH),
    ("2026-12-18T12:00:00", OLD_ENOUGH),
])
def test_the_limit_itself_is_old_enough(published, status):
    age = judge(WEEK, "1.0.0", [published], now=NOW)
    assert (age.status, age.allow) == (status, status == OLD_ENOUGH)


@pytest.mark.parametrize("dates, why", [
    (None, NO_DATE), ([], NO_DATE), ([""], NO_DATE), (["yesterday"], NO_DATE),
    (["2026-02-30T00:00:00Z"], NO_DATE), (["2020-01-01"], NO_DATE), ([1577836800], NO_DATE),
    (["0001-01-01T00:00:00+14:00"], NO_DATE), (["2020-01-01T00:00:00Z\nALLOW"], NO_DATE),
    (["2020-01-01T00:00:00Z", ""], NO_DATE),  # the file without a date may be the new one
    (["2026-12-25T12:00:01Z"], FUTURE), (["2020-01-01T00:00:00Z", "2099-01-01T00:00:00Z"], FUTURE),
])
def test_an_age_that_is_not_known_does_not_pass(dates, why):
    age = judge(WEEK, "1.0.0", dates, now=NOW)
    assert (age.status, age.allow, age.why) == (UNKNOWN, False, why)
    assert age.to_dict() == {"status": UNKNOWN, "version": "1.0.0", "published": None,
                             "age_days": None, "min_age_days": 7.0, "why": why}
    assert why in age.describe() and "\n" not in age.describe()


def test_the_newest_file_of_a_release_decides():
    age = judge(WEEK, "1.0.0", ["2020-01-01T00:00:00Z", "2026-12-23T12:00:00Z"], now=NOW)
    assert age.status == TOO_NEW
    assert age.describe() == "published 2 days ago, on 2026-12-23 (at least 7 days required)"


# ------------------------------------------------------------------ registries


class _Answer(io.BytesIO):
    status = 200

    def __init__(self, body: bytes) -> None:
        super().__init__(body)
        self.headers = {"Content-Length": str(len(body))}


@pytest.fixture
def home(tmp_path: Path, monkeypatch) -> Path:
    folder = tmp_path / "home"
    folder.mkdir()
    monkeypatch.setenv("HOME", str(folder))
    monkeypatch.setenv("USERPROFILE", str(folder))
    monkeypatch.setenv("SKILLTOTAL_CACHE_DIR", str(tmp_path / "cache"))
    for name in (collector.NPM_REGISTRY_ENV, collector.PYPI_INDEX_ENV):
        monkeypatch.delenv(name, raising=False)
    return folder


@pytest.fixture
def registry(home, monkeypatch):
    """``registry(routes)`` serves url -> body (bytes, or an object sent as JSON); any other url is
    a 404. Returns the list of urls asked for."""
    def install(routes: dict) -> list[str]:
        asked: list[str] = []

        def answer(url: str):
            asked.append(url)
            if url not in routes:
                raise urllib.error.HTTPError(url, 404, "Not Found", {}, io.BytesIO(b"{}"))
            body = routes[url]
            return _Answer(body if isinstance(body, bytes) else json.dumps(body).encode())

        monkeypatch.setattr(collector, "_open", lambda url, **kw: answer(
            url if isinstance(url, str) else url.full_url))
        monkeypatch.setattr(collector, "_marketplace_send",
                            lambda request, timeout: answer(request.full_url))
        return asked
    return install


NPM = "https://registry.npmjs.org/tiny"


def _npm(published: object, version: str = "1.2.3", files: dict | None = None,
         own_version: str = "") -> dict:
    tarball = f"{NPM}/-/tiny-{version}.tgz"
    manifest = {"name": "tiny", "version": version, "dist": {"tarball": tarball}}
    body = _tgz({"package/package.json": json.dumps(
        {"name": "tiny", "version": own_version or version}).encode(),
        **(files or {"package/index.js": b"module.exports = 1;\n"})})
    return {f"{NPM}/latest": manifest, f"{NPM}/{version}": manifest, tarball: body,
            NPM: {"name": "tiny", "dist-tags": {"latest": version},
                  "versions": {version: manifest},
                  "time": {"created": "2015-01-01T00:00:00.000Z", version: published}}}


def _pypi(*uploaded: object) -> dict:
    wheel = "https://files.pythonhosted.org/packages/tiny-1.0-py3-none-any.whl"
    urls = [{"packagetype": "bdist_wheel" if n == 0 else "sdist", "url": wheel,
             "filename": "tiny-1.0-py3-none-any.whl" if n == 0 else f"tiny-1.0-{n}.tar.gz",
             "upload_time_iso_8601": when} for n, when in enumerate(uploaded)]
    doc = {"info": {"name": "tiny", "version": "1.0"}, "urls": urls}
    return {"https://pypi.org/pypi/tiny/json": doc, "https://pypi.org/pypi/tiny/1.0/json": doc,
            wheel: _zip({"tiny/__init__.py": "x = 1\n",
                         "tiny-1.0.dist-info/METADATA": "Name: tiny\nVersion: 1.0\n"})}


GALLERY = f"{collector._VSM_GALLERY}/extensionquery"
VSPACKAGE = f"{collector._VSM_GALLERY}/publishers/acme/vsextensions/tiny/1.2.3/vspackage"


def _builds(*uploaded: tuple[str, object]) -> dict:
    return {"results": [{"extensions": [{
        "publisher": {"publisherName": "acme"}, "extensionName": "tiny",
        "versions": [{"version": "1.2.3", "targetPlatform": platform, "lastUpdated": when}
                     for platform, when in uploaded]}]}]}


def _vscode(*uploaded: tuple[str, object]) -> dict:
    first = "" if uploaded[0][0] == "universal" else f"?targetPlatform={uploaded[0][0]}"
    return {GALLERY: _builds(*uploaded), VSPACKAGE + first: _vsix()}


def _openvsx(when: object, platforms=("universal",)) -> dict:
    doc = json.loads(_ovsx_doc("1.2.3", platforms))
    doc["timestamp"] = when
    return {f"{collector._OPENVSX_API}/acme/tiny": doc,
            f"{collector._OPENVSX_API}/acme/tiny/1.2.3": doc,
            **{url: _vsix() for url in doc["downloads"].values()}}


def _guard(capsys, *args: str) -> tuple[int, dict]:
    code = main(["guard", *args, "--json"])
    return code, json.loads(capsys.readouterr().out)


REGISTRIES = {
    "npm:tiny": lambda when: _npm(when),
    "npm:tiny@1.2.3": lambda when: _npm(when),
    "pypi:tiny": lambda when: _pypi(when),
    "pypi:tiny==1.0": lambda when: _pypi(when),
    "vscode:acme.tiny": lambda when: _vscode(("universal", when)),
    "vscode:acme.tiny@1.2.3": lambda when: _vscode(("universal", when)),
    "openvsx:acme.tiny": lambda when: _openvsx(when),
    "openvsx:acme.tiny@1.2.3": lambda when: _openvsx(when),
}


@pytest.mark.parametrize("source", REGISTRIES)
def test_every_registry_dates_its_release(source, registry, capsys):
    registry(REGISTRIES[source](_ago(days=3)))
    code, out = _guard(capsys, source, "--min-age", "7d")
    age = out["release_age"]
    assert (code, out["decision"]) == (EXIT_FAIL_ON_HIGH, "block")
    assert (age["status"], age["age_days"], age["min_age_days"]) == (TOO_NEW, 3, 7.0)
    assert age["version"] == ("1.0" if source.startswith("pypi") else "1.2.3")
    assert age["published"].startswith(_ago(days=3)[:10])
    assert [r for r in out["reasons"] if r.startswith("published 3 days ago")] == out["reasons"]
    # A gate next to the report: the report's own numbers know nothing of it.
    assert out["risk_score"] == 0 and out["risk_level"] == "low"

    registry(REGISTRIES[source](_ago(days=30)))
    code, out = _guard(capsys, source, "--min-age", "7d")
    assert (code, out["decision"], out["reasons"]) == (EXIT_OK, "allow", [])
    assert (out["release_age"]["status"], out["release_age"]["age_days"]) == (OLD_ENOUGH, 30)

    for unusable in (None, "soon", (datetime.now(timezone.utc) + WEEK).isoformat()):
        registry(REGISTRIES[source](unusable))
        code, out = _guard(capsys, source, "--min-age", "7d")
        assert (code, out["release_age"]["status"]) == (EXIT_FAIL_ON_HIGH, UNKNOWN)
        assert out["reasons"][0].startswith("release age not known: ")


@pytest.mark.parametrize("source", REGISTRIES)
def test_off_by_default_asks_and_says_nothing_more(source, registry, capsys):
    routes = REGISTRIES[source](_ago(hours=1))
    asked = registry(routes)
    code, out = _guard(capsys, source)
    assert code == EXIT_OK and "release_age" not in out
    before = list(asked)
    assert NPM not in before  # npm's dated document, which can be megabytes
    main(["guard", source])
    assert "Age " not in capsys.readouterr().out

    after = registry(routes)
    _guard(capsys, source, "--min-age", "7d")
    # npm's per-version document has no date, so it costs one more; the others already said.
    assert sorted(after) == sorted([*before, NPM] if source.startswith("npm") else before)


def test_a_file_added_to_an_old_pypi_release_makes_it_new(registry, capsys):
    registry(_pypi(_ago(days=900), _ago(hours=5)))
    code, out = _guard(capsys, "pypi:tiny==1.0", "--min-age", "7d")
    assert (code, out["release_age"]["age_days"]) == (EXIT_FAIL_ON_HIGH, 0)
    assert out["reasons"][0].startswith("published 5 hours ago")


def test_the_newest_platform_build_of_an_extension_decides(registry, capsys):
    registry(_vscode(("linux-x64", _ago(days=90)), ("win32-x64", _ago(days=1))))
    code, out = _guard(capsys, "vscode:acme.tiny", "--min-age", "7d")
    assert (code, out["release_age"]["age_days"]) == (EXIT_FAIL_ON_HIGH, 1)

    # Open VSX dates one build in its document; the list of versions dates them all.
    gallery = f"{collector._OPENVSX_GALLERY}/extensionquery"
    asked = registry({**_openvsx(_ago(days=90), ("linux-x64", "win32-x64")),
                      gallery: _builds(("linux-x64", _ago(days=90)), ("win32-x64", _ago(days=1)))})
    code, out = _guard(capsys, "openvsx:acme.tiny", "--min-age", "7d")
    assert (code, out["release_age"]["age_days"]) == (EXIT_FAIL_ON_HIGH, 1)
    assert asked.count(gallery) == 1


def test_an_npm_date_comes_from_the_mirror_the_package_came_from(registry, monkeypatch, capsys):
    monkeypatch.setenv(collector.NPM_REGISTRY_ENV, "https://npm.corp.example")
    public = _npm(_ago(days=30))
    routes = json.loads(json.dumps({u: b for u, b in public.items() if isinstance(b, dict)})
                        .replace("registry.npmjs.org", "npm.corp.example"))
    routes = {u.replace("registry.npmjs.org", "npm.corp.example"): b for u, b in routes.items()}
    tarball = next(b for b in public.values() if isinstance(b, bytes))
    asked = registry({**routes, "https://npm.corp.example/tiny/-/tiny-1.2.3.tgz": tarball})
    code, out = _guard(capsys, "npm:tiny", "--min-age", "7d")
    assert (code, out["release_age"]["status"]) == (EXIT_OK, OLD_ENOUGH)
    assert asked and all(u.startswith("https://npm.corp.example/") for u in asked)


def test_a_source_without_a_registry_has_no_known_age(home, tmp_path, monkeypatch, capsys):
    folder = tmp_path / "tiny"
    folder.mkdir()
    (folder / "index.js").write_text("module.exports = 1;\n", encoding="utf-8")
    code, out = _guard(capsys, str(folder), "--min-age", "7d")
    assert (code, out["release_age"]["why"]) == (EXIT_FAIL_ON_HIGH, NO_REGISTRY)

    # A clone: its commits carry dates, all of them its author's choice.
    monkeypatch.setattr(collector, "_collect_remote",
                        lambda source, on_size=None: collector._collect_local(str(folder)))
    code, out = _guard(capsys, "https://github.com/acme/tiny", "--min-age", "7d")
    assert (code, out["release_age"]["why"]) == (EXIT_FAIL_ON_HIGH, NO_REGISTRY)


# ------------------------------------------------------------------ the date beside the scan


def _slow(monkeypatch, wait_for) -> None:
    """``wait_for(url)`` runs before the stand-in registry answers ``url``."""
    answer = collector._open

    def opened(url, **kw):
        wait_for(url if isinstance(url, str) else url.full_url)
        return answer(url, **kw)

    monkeypatch.setattr(collector, "_open", opened)


@pytest.mark.parametrize("source, installed", [
    ("npm:tiny", False), ("npm:tiny@1.2.3", False), ("npm:tiny", True)])
def test_the_date_is_asked_for_beside_the_scan(source, installed, registry, monkeypatch, capsys):
    registry(_npm(_ago(days=3)))
    asked = threading.Event()
    beside: list[bool] = []

    def wait_for(url: str) -> None:
        if url == NPM:
            asked.set()
        elif url.endswith(".tgz"):  # the download goes on only once the date was asked for
            beside.append(asked.wait(20))

    _slow(monkeypatch, wait_for)
    if installed:
        _installed(monkeypatch, ("tiny", "mcp_server", source))
    assert main(["guard", "--installed" if installed else source, "--min-age", "7d"]) == (
        EXIT_FAIL_ON_HIGH)
    assert beside == [True] and "published 3 days ago" in capsys.readouterr().out


def test_a_new_release_is_still_scanned_and_both_reasons_are_given(registry, capsys):
    registry(_npm(_ago(hours=3), files={"package/index.js": EVAL_JS}))
    code, out = _guard(capsys, "npm:tiny", "--min-age", "7d")
    assert code == EXIT_FAIL_ON_HIGH and out["risk_score"] > 0
    assert any(r.startswith("published 3 hours ago") for r in out["reasons"])
    assert any(not r.startswith("published") for r in out["reasons"])


def test_a_second_scan_for_an_accept_file_asks_for_the_date_once(registry, tmp_path, capsys):
    asked = registry(_npm(_ago(hours=3), files={"package/index.js": EVAL_JS}))
    _guard(capsys, "npm:tiny", "--min-age", "7d", "--accept", str(_accept(tmp_path / "a.json")))
    assert asked.count(NPM) == 1


def test_without_a_limit_no_lookup_is_started(registry, monkeypatch, capsys):
    registry(_npm(_ago(hours=3)))
    monkeypatch.setattr(cli, "_ask_dates", lambda *a, **kw: pytest.fail("asked for a date"))
    assert _guard(capsys, "npm:tiny")[0] == EXIT_OK
    _installed(monkeypatch, ("tiny", "mcp_server", "npm:tiny"))
    assert main(["guard", "--installed"]) == EXIT_OK


@pytest.mark.parametrize("error, why", [
    (TimeoutError("timed out"), NO_ANSWER), (urllib.error.URLError(TimeoutError()), NO_ANSWER),
    (urllib.error.URLError("refused"), NOT_READ), (RuntimeError("a bug"), NOT_READ),
])
def test_why_there_is_no_date_is_said_truthfully(error, why, home, registry, scans, monkeypatch,
                                                 capsys):
    registry(_npm(_ago(days=300)))

    def wait_for(url: str) -> None:
        if url == NPM:
            raise error

    _slow(monkeypatch, wait_for)
    code, out = _guard(capsys, "npm:tiny", "--min-age", "7d")
    assert (code, out["release_age"]["why"]) == (EXIT_FAIL_ON_HIGH, why)
    _write(home, '[policy]\nmin_age = "7d"\n')
    assert why in json.dumps(_hook("npm install tiny"))


def test_a_registry_that_never_ends_its_answer_is_a_timeout(registry, monkeypatch, capsys):
    registry(_npm(_ago(days=300)))
    over = threading.Event()
    _slow(monkeypatch, lambda url: over.wait(30) if url == NPM else None)
    monkeypatch.setattr(cli, "AGE_WAIT_S", 0.05)
    try:
        code, out = _guard(capsys, "npm:tiny", "--min-age", "7d")
    finally:
        over.set()
    assert (code, out["release_age"]["why"]) == (EXIT_FAIL_ON_HIGH, NO_ANSWER)


def test_a_marketplace_timeout_keeps_its_reason(registry, monkeypatch):
    registry({})

    def send(request, timeout):
        raise urllib.error.URLError(TimeoutError("timed out"))

    monkeypatch.setattr(collector, "_marketplace_send", send)
    release = collector.Release("openvsx:acme.tiny@1.2.3")
    assert collector.release_dates(release) == (None, NO_ANSWER)


# ------------------------------------------------------------------ option and config


@pytest.mark.parametrize("value", ["7", "", "-1d", "7days", "1.5d"])
def test_a_bad_option_is_a_usage_error(value, registry, capsys):
    asked = registry({})
    with pytest.raises(SystemExit) as stop:
        main(["guard", "npm:tiny", f"--min-age={value}"])
    assert stop.value.code == EXIT_ERROR and not asked
    assert "whole number and a unit" in capsys.readouterr().err


def _write(folder: Path, text: str) -> Path:
    path = folder / config.CONFIG_NAME
    path.write_text(text, encoding="utf-8")
    return path


def test_the_users_config_sets_it_and_the_option_wins(home, registry, capsys):
    registry(_npm(_ago(days=3)))
    _write(home, '[policy]\nmin_age = "7d"  # hold new releases\n"ST-SENS-WORD" = "warn"\n')
    assert _guard(capsys, "npm:tiny")[0] == EXIT_FAIL_ON_HIGH
    assert _guard(capsys, "npm:tiny", "--min-age", "2d")[0] == EXIT_OK
    code, out = _guard(capsys, "npm:tiny", "--min-age", "0d")
    assert code == EXIT_OK and "release_age" not in out
    _write(home, '[policy]\nmin_age = "0d"\n')
    assert "release_age" not in _guard(capsys, "npm:tiny")[1]


@pytest.mark.parametrize("line", [
    'min_age = "7"', "min_age = 7", 'min_age = ""', 'min-age = "7d"', 'min_age = "7d',
])
def test_a_limit_that_cannot_be_read_is_an_error_not_no_limit(line, home, registry, capsys):
    asked = registry(_npm(_ago(days=300)))
    _write(home, f"[policy]\n{line}\n")
    assert main(["guard", "npm:tiny"]) == EXIT_ERROR
    assert ".skilltotal.toml" in capsys.readouterr().err and not asked


@pytest.mark.parametrize("text", [
    '[policy]\nmin_age = "7d"\n', 'policy.min_age = "7d"\n', 'policy = { min_age = "7d" }\n',
    'min_age = "7d"\n',
])
def test_the_python_3_10_parser_never_drops_the_limit(text, home, monkeypatch):
    monkeypatch.setattr(config, "tomllib", None)
    _write(home, text)
    if "policy" in text:
        assert config.user_min_age() == WEEK
    else:
        with pytest.raises(config.ConfigError):
            config.user_min_age()


AFTER_POLICY = '[policy]\n"ST-SENS-WORD" = "warn"\n'


@pytest.mark.parametrize("without_tomllib", [False, True])
@pytest.mark.parametrize("raw", [
    '[policy]\nmin_age = "7d"\n'.encode("utf-16"),       # what > writes in Windows PowerShell
    '[policy]\nmin_age = "7d"\n'.encode("utf-16-le"),
    b'[policy]\nmin_age = "7d"\x00\n',
    b'# caf\xe9\n[policy]\nmin_age = "7d"\n',
    'policy = { "ST#X" = "warn", min_age = "7d" }',
    '[policy]\n"min\\u005fage" = "7d"',
    '"polic\\u0079" = { "min\\u005fage" = "7d" }',
    '[policy]\nminimum_age = "7d"', '[policy]\nmin_release_age = "7d"', '[policy]\nminage = "7d"',
    '[policy]\nage = "7d"', '[policy]\ncooldown = "7d"', 'minimum_age = "7d"',
    'minimum_release_age = "7d"', 'MIN_AGE = "7d"',
    '[polcy]\nmin_age = "7d"', '[policy.guard]\nmin_age = "7d"', '[[policy]]\nmin_age = "7d"',
    '[policy] # mine\nmin_age = "7d"', "['policy']\nmin_age = '7d'",
    AFTER_POLICY + '[policy]\nmin_age = "7d"', AFTER_POLICY + '[other]\nmin_age = "7d"',
    'policy = "7d"', '[policy]\nmin_age = "7d"\nthis is not TOML', 'min_age: 7d',
    'exclude = [\n  "a", # one\n]\npolicy.min_age = "7d"', 'baseline = """\n[policy]"""\nx = 1',
])
def test_a_limit_the_users_config_may_set_is_applied_or_an_error(raw, without_tomllib, home,
                                                                monkeypatch):
    if without_tomllib:
        monkeypatch.setattr(config, "tomllib", None)
    (home / config.CONFIG_NAME).write_bytes(raw if isinstance(raw, bytes) else raw.encode())
    try:
        limit = config.user_min_age()
    except config.ConfigError:
        return
    # The one other right answer. A string that only looks like a table sets nothing.
    assert limit == WEEK or b"baseline" in (raw.encode() if isinstance(raw, str) else raw)


@pytest.mark.parametrize("without_tomllib", [False, True])
@pytest.mark.parametrize("raw, expected", [
    (b'# my limit\r[policy]\rmin_age = "7d"\r', WEEK),
    (b'\xef\xbb\xbf[policy]\r\nmin_age = "7d"', WEEK),
    (b'exclude = [ # some\n  "a",\n  "b[]", # more\n]\n[policy]\nmin_age = "7d"\n', WEEK),
    (b'[policy]\n# min_age = "7d"\n"ST-SENS-WORD" = "warn"\n', None),
    (b'fail_on = "high" # not an age\nfail_on_score = 50\npackage = "x"\n', None), (b"", None),
])
def test_a_plain_config_is_read_for_its_limit(raw, expected, without_tomllib, home, monkeypatch):
    if without_tomllib:
        monkeypatch.setattr(config, "tomllib", None)
    (home / config.CONFIG_NAME).write_bytes(raw)
    assert config.user_min_age() == expected


WARN = '"ST-NET-PY" = "warn"'
AGENT = '"ST-AGENT-AUTORUN" = "warn"'


@pytest.mark.parametrize("without_tomllib", [False, True])
@pytest.mark.parametrize("raw", [
    f"[policy]  # gates\n{WARN}\n", f"[ policy ]\n{WARN}\n", f"[\tpolicy ] # gates\n{WARN}\n",
    f"policy = {{ {WARN} }}\n", f"policy.{WARN}\n", f"['policy']\n{WARN}\n",
    '[policy]\n"ST-NET-PY" = """warn"""\n', "'fail_on' = 'high'\n",
    "baseline = '''C:\\ci\\base.json'''\n",
    f"# caf\xe9\n[policy]\n{WARN}\n".encode("cp1252"),
    f"# caf\xe9\npolicy = {{ {WARN} }}\n".encode("cp1252"),
    # A rule id with "AGE" in it, and a folder with "age" in its name.
    f"policy = {{ {AGENT} }}\n", f"policy.{AGENT}\n", f"[policy] # x\n{AGENT}\n",
    f'exclude = ["packages/**"]\npolicy = {{ {WARN} }}\n', '"exclude" = ["packages/**"]\n',
])
def test_a_config_without_a_limit_changes_nothing(raw, without_tomllib, home, registry, scans,
                                                  monkeypatch, capsys):
    if without_tomllib:
        monkeypatch.setattr(config, "tomllib", None)
    registry(_npm(_ago(hours=1)))
    (home / config.CONFIG_NAME).write_bytes(raw if isinstance(raw, bytes) else raw.encode())
    assert main(["guard", "npm:tiny"]) == EXIT_OK
    shown = capsys.readouterr()
    assert shown.err == "" and "Age " not in shown.out
    assert _decision(_hook("npm install tiny")) is None


LIMIT = '[policy]\nmin_age = "7d"\n'


@pytest.mark.parametrize("without_tomllib", [False, True])
@pytest.mark.parametrize("raw", [
    # Appended by Windows PowerShell: >> writes UTF-16, Add-Content one byte a letter.
    f"[policy]\n{WARN}\n".encode() + 'min_age = "7d"\r\n'.encode("utf-16-le"),
    f"[policy]\r\n{WARN}\r\n".encode("utf-16") + b'min_age = "7d"\r\n',
    LIMIT.encode("utf-16-be"), LIMIT.encode("utf-32"), LIMIT.upper().encode("utf-16"),
    b'[policy]\nmin_a\x00ge = "7d"\n', f"[policy]\n{WARN}\x00\n".encode(),
    b'[policy]\nmin_age = "7d" # caf\xe9\n', b'policy = { MIN_AGE = "7d" } # caf\xe9\n',
    'policy = { "min_\\u0061ge" = "7d" }', 'policy."min_\\U00000061ge" = "7d"',
    'policy = { "min_\\x61ge" = "7d" }',  # an escape of TOML 1.1
    # Cyrillic letters that look the same.
    '[policy]\nmin_\u0430g\u0435 = "7d"\n', 'policy = { "min_\u0430g\u0435" = "7d" }',
    '[policy]\nmin_\u0430g\u0435 = "7d"\n'.encode("cp1251"),
    'policy = { min_a\u200bge = "7d" }',  # an invisible character
    '[policy]\nmin_\u0430g\u0435 = "7d"\n'.encode("utf-16"),
    '[ policy ] # mine\nmin_age = "7d"', '[policy] # x\n[policy]\nmin_age = "7d"',
    '[ policy ]\ncooldown = "7d"', '[policy] # x\ncooldown = "7d"', "policy = 7",
    "'policy' = '7d'", '"min\\u005fage" = "7d"', '"min_release" = "7d"',
    '[guard]\nmin_release = "7d"', '[guard]\nmin_age = "7d"',
    'x = """\n[policy]\n"""\n[policy]\nmin_age = "7d"',
])
def test_a_limit_in_disguise_is_applied_or_an_error(raw, without_tomllib, home, monkeypatch):
    if without_tomllib:
        monkeypatch.setattr(config, "tomllib", None)
    (home / config.CONFIG_NAME).write_bytes(raw if isinstance(raw, bytes) else raw.encode())
    try:
        limit = config.user_min_age()
    except config.ConfigError:
        return
    assert limit == WEEK


@pytest.mark.parametrize("without_tomllib", [False, True])
@pytest.mark.parametrize("raw, key", [
    ('cooldown = "7d"\n', "cooldown"), ('[guard]\ncooldown = "7d"\n', "cooldown"),
    ("[guard]\ncooldown = 7\n", "cooldown"), ('guard = { "cooldown" = "7d" }\n', "cooldown"),
    ('"cooldown" = "7d"\n', "cooldown"), ('policy = {}\nhold = 7\n', "hold"),
    ('exclude-newer = "7 days"\n', "exclude-newer"), ("[guard] # x\nmax_age = 7\n", "max_age"),
    ('cooldown = "7d"\n'.encode("utf-16"), "cooldown"), ('agents = ["a"]\n', "agents"),
    # Named like a rule, but no rule takes such a value.
    ('[policy]\n"ST-MIN-AGE" = "7d"\n', "policy.ST-MIN-AGE"),
    (f'policy = {{ {WARN}, "ST-MIN-AGE" = 7 }}\n', "policy.ST-MIN-AGE"),
    (f'[policy]\n"ST-NET-PY" = 0x{"f" * 6000}\n', "policy.ST-NET-PY"),
    # Not TOML: always a note, with the keys that are not of a config where there are any.
    ("cooldown: 7d\n", "cooldown"), ('{"cooldown": "7d"}\n', "cooldown"),
    ('cooldown "7d"\n', "not valid TOML"), ("x y\n", "not valid TOML"),
    ('fail_on = "high\n', "not valid TOML"),
    (f'exclude = ["packages/**"]\nx y\n[policy]\n{AGENT}\n', "not valid TOML"),
    (f"policy = {{ {AGENT}, {WARN} }} # y\nx y\n", "not valid TOML"),
    ("# min_age = 7d\nx y\n", "not valid TOML"),
    (f"# \u043c\u043e\u0439\n[policy]\n{WARN}\n".encode("utf-16"), "not UTF-8"),
    (f"[policy]\r\n{AGENT}\r\n".encode("utf-16-le"), "not UTF-8"),
    (f"[policy]\n{WARN}\n".encode("utf-16-be"), "not UTF-8"),
    ('exclude = ["packages/**"]\n'.encode("utf-16"), "not UTF-8"),
])
def test_a_key_that_sets_nothing_gets_a_note(raw, key, without_tomllib, home, registry,
                                             monkeypatch, capsys):
    if without_tomllib:
        monkeypatch.setattr(config, "tomllib", None)
    registry(_npm(_ago(hours=1)))
    (home / config.CONFIG_NAME).write_bytes(raw if isinstance(raw, bytes) else raw.encode())
    code = main(["guard", "npm:tiny", "--json"])
    shown = capsys.readouterr()
    assert code == EXIT_OK and "release_age" not in json.loads(shown.out)
    assert shown.err.startswith("note: ") and shown.err.count("\n") == 1
    assert key in shown.err and "min_age" in shown.err


def test_the_note_cannot_drive_the_terminal_and_stays_short(home, registry, capsys):
    registry(_npm(_ago(hours=1)))
    _write(home, "".join(f"k{i} = 1\n" for i in range(99)) + f'"\\u001b[2J\\n{"x" * 5000}" = 1\n')
    assert main(["guard", "npm:tiny"]) == EXIT_OK
    _write(home, f'"\\u001b[2J\\n{"x" * 5000}" = 1\n')
    assert main(["guard", "npm:tiny"]) == EXIT_OK
    err = capsys.readouterr().err
    assert "\x1b" not in err and err.count("note: ") == err.count("\n") == 2 and len(err) < 900


@pytest.mark.parametrize("header", ["[policy]  # gates", "[ policy ]"])
def test_the_python_3_10_parser_reads_every_plain_table_header(header):
    assert config._fallback_parse(f"{header}\n{WARN}\n") == {"policy": {"ST-NET-PY": "warn"}}
    assert "other" in config._fallback_parse("[other] # not a table of the config\nx = 1\n")


@pytest.mark.parametrize("without_tomllib", [False, True])
@pytest.mark.parametrize("raw", [
    # Under [policy], in a file that is not TOML.
    '[policy]\ncooldown: "7d"', "[policy]\nmin_days: 7", "[policy]\ncooldown = 7d",
    '[policy]\ncooldown "7d"', '[policy]\nhold = "7d"\nx y', '[policy]\n"hold": 7',
    f"[policy]\n{WARN}\nwait a week", '[policy\ncooldown = "7d"', '[policy]\n[cooldown = "7d"',
    '[ "policy" ] # x\nhold: 7d', '[Policy]\nhold: 7d', '[policy]\n[x]\n[policy]\nhold: 7d',
    # [policy] in another form.
    'policy: "7d"', "policy:\n  cooldown: 7d", '{"policy": {"cooldown": "7d"}}', 'policy "7d"',
    'policy = { cooldown = "7d" }\nx y', f'policy = {{ {WARN}, hold = "7d" }}\nx y',
    'policy.cooldown = "7d"\nx y', "policy = 7d",
    # A name that reads like the limit, anywhere.
    'min_age "7d"', "min_age 7d", "min age: 7d", '{"min_age" 7d}', '{"min_release_age": "7d"}',
    'fail_on = "high, min_age = "7d"', "\u201cmin_age\u201d = \u201c7d\u201d", 'x y\nage = "7d"',
    'x y\nm\u0456n_\u0430ge "7d"', '[other]\nminimum-release-age: 7d',
])
def test_a_limit_in_a_file_that_is_not_toml_stops(raw, without_tomllib, home, registry, scans,
                                                  monkeypatch, capsys):
    if without_tomllib:
        monkeypatch.setattr(config, "tomllib", None)
    asked = registry(_npm(_ago(hours=1)))
    (home / config.CONFIG_NAME).write_bytes(raw.encode())
    assert main(["guard", "npm:tiny"]) == EXIT_ERROR and not asked
    assert capsys.readouterr().err.startswith("error: ")
    assert _decision(_hook("npm install tiny")) == "ask"


LINES = [
    "[policy]", "[policy] # x", "[ policy ]", "[policy", "[other]", "[other] # x", "[[policy]]",
    'min_age = "7d"', "min_age = '7d' # x", '"min_age" = "7d"', "min_age: 7d", '# min_age = "7d"',
    'policy = { min_age = "7d" }', 'policy.min_age = "7d"', f"policy = {{ {AGENT} }}", WARN, AGENT,
    'cooldown = "7d"', "cooldown: 7d", "min_days = 7", "x y", "", 'fail_on = "high"',
    'exclude = ["packages/**"]', "exclude = [", "]", '"a",', '"""', "'''", 'baseline = """',
    "baseline = '''",'baseline = "a # b"', '"min_\\u0061ge" = "7d"',
]


def test_both_parsers_give_the_same_answer_for_random_files(home, monkeypatch):
    tomllib = pytest.importorskip("tomllib")
    pick = random.Random(5)
    seen = set()
    for _ in range(3000):
        text = "\n".join(pick.choices(LINES, k=pick.randint(1, 6)))
        _write(home, text)
        answers = []
        for parser in (tomllib, None):
            monkeypatch.setattr(config, "tomllib", parser)
            notes: list[str] = []
            try:
                answers.append((config.user_min_age(notes), notes))
            except config.ConfigError:
                answers.append(("error", notes))
        assert answers[0] == answers[1], text
        seen.add((answers[0][0], bool(answers[0][1])))
        try:
            tomllib.loads(text)
        except ValueError:  # never silent
            assert answers[0][0] == "error" or notes, text
    assert seen == {(WEEK, False), (None, False), (None, True), ("error", False)}


def _broken_link(path: Path) -> None:
    try:
        path.symlink_to(path.parent / "gone.toml")
    except OSError:
        pytest.skip("this account cannot make symbolic links")


@pytest.mark.parametrize("put", [
    Path.mkdir, _broken_link, lambda path: path.write_bytes('min_age = "7d"'.encode("utf-16")),
    lambda path: path.write_bytes(b"#" * (config._MAX_CONFIG_BYTES + 1)),
], ids=["folder", "broken link", "utf-16", "too large"])
def test_an_unreadable_users_config_stops_guard_and_makes_the_hook_ask(put, home, registry, scans,
                                                                       capsys):
    registry(_npm(_ago(days=300)))
    put(home / config.CONFIG_NAME)
    assert main(["guard", "npm:tiny"]) == EXIT_ERROR
    assert ".skilltotal.toml" in capsys.readouterr().err
    answer = _hook("npm install tiny")
    assert _decision(answer) == "ask" and "has an error" in json.dumps(answer)


@pytest.mark.parametrize("error, code", [
    (PermissionError(13, "denied"), "error"), (FileNotFoundError(2, "missing"), None),
    (NotADirectoryError(20, "not a folder"), None), (OSError(5, "input/output error"), "error"),
])
def test_a_config_that_cannot_be_looked_for_is_not_a_missing_one(error, code, home, monkeypatch):
    def lstat(path, **kw):
        raise error

    monkeypatch.setattr(config.os, "lstat", lstat)
    if code is None:
        assert config.user_min_age() is None
    else:
        with pytest.raises(config.ConfigError, match="cannot read config"):
            config.user_min_age()


def test_a_config_without_a_limit_does_not_stop_guard(home, registry, capsys):
    registry(_npm(_ago(hours=1)))
    _write(home, 'fail_onn = "high"  # not a key; guard does not mind\n# min_age is off\n')
    assert _guard(capsys, "npm:tiny")[0] == EXIT_OK


@pytest.mark.parametrize("relaxed", ['min_age = "0d"', 'min_age = "1h"'])
def test_no_config_but_the_users_own_can_relax_it(relaxed, home, registry, tmp_path, monkeypatch,
                                                  capsys):
    text = f"[policy]\n{relaxed}\n"
    project = tmp_path / "project"
    project.mkdir()
    _write(project, text)
    monkeypatch.chdir(project)  # the folder `scan` reads its config from
    registry(_npm(_ago(days=3), files={"package/index.js": b"module.exports = 1;\n",
                                       "package/.skilltotal.toml": text.encode()}))
    assert _guard(capsys, "npm:tiny", "--min-age", "7d")[1]["release_age"]["status"] == TOO_NEW
    _write(home, '[policy]\nmin_age = "7d"\n')
    assert _guard(capsys, "npm:tiny")[1]["release_age"]["status"] == TOO_NEW

    # `scan` says so instead of ignoring the line: nobody should think that the project set it.
    assert main(["scan", str(project), "--json"]) == EXIT_ERROR
    assert "only in your own ~/.skilltotal.toml" in capsys.readouterr().err


def test_a_scan_in_the_home_folder_takes_the_users_config(home, tmp_path, monkeypatch, capsys):
    _write(home, '[policy]\nmin_age = "7d"\n')
    target = tmp_path / "target"
    target.mkdir()
    (target / "index.js").write_text("module.exports = 1;\n", encoding="utf-8")
    monkeypatch.chdir(home)
    assert main(["scan", str(target), "--json"]) == EXIT_OK
    assert "release_age" not in json.loads(capsys.readouterr().out)


# ------------------------------------------------------------------ one version let through


def _accept(path: Path, **entry) -> Path:
    path.write_text(json.dumps({"format": "skilltotal-accept", "version": 1, "accepted": [
        {"component": "npm:tiny", "version": "1.2.3", "release_age": True,
         "reason": "fixes the bug we are hit by", **entry}]}), encoding="utf-8")
    return path


def test_an_accept_entry_lets_one_exact_version_through(registry, tmp_path, capsys):
    registry(_npm(_ago(hours=3)))
    path = _accept(tmp_path / "accept.json")
    args = ["guard", "npm:tiny", "--min-age", "7d", "--accept", str(path)]
    assert main(args) == EXIT_OK
    shown = capsys.readouterr()
    assert "ACCEPTED: fixes the bug we are hit by" in shown.out and not shown.err
    age = _guard(capsys, *args[1:])[1]["release_age"]
    assert (age["status"], age["accepted_reason"]) == (ACCEPTED, "fixes the bug we are hit by")

    # Without a limit the entry has nothing to do, and is not called stale.
    assert main(["guard", "npm:tiny", "--accept", str(path)]) == EXIT_OK
    assert not capsys.readouterr().err

    for other in ({"version": "1.2.4"}, {"component": "npm:other"}, {"expires": "2020-01-01"},
                  {"release_age": False, "findings": ["0123456789abcdef"]}):
        _accept(path, **other)
        assert main(args) == EXIT_FAIL_ON_HIGH
        capsys.readouterr()


def test_the_accepted_version_is_the_registrys_not_the_packages(registry, tmp_path, capsys):
    # The new release calls itself 1.2.3 in its own manifest; the registry says 6.6.6.
    registry(_npm(_ago(hours=3), version="6.6.6", own_version="1.2.3"))
    path = _accept(tmp_path / "accept.json")
    code, out = _guard(capsys, "npm:tiny", "--min-age", "7d", "--accept", str(path))
    assert (code, out["release_age"]["version"]) == (EXIT_FAIL_ON_HIGH, "6.6.6")


def test_accepting_the_age_accepts_no_finding(registry, tmp_path, capsys):
    registry(_npm(_ago(hours=3), files={"package/index.js": EVAL_JS}))
    path = _accept(tmp_path / "accept.json")
    code, out = _guard(capsys, "npm:tiny", "--min-age", "7d", "--accept", str(path))
    assert code == EXIT_FAIL_ON_HIGH and out["release_age"]["status"] == ACCEPTED
    assert out["reasons"] and not any("published" in r for r in out["reasons"])


def test_write_accept_drafts_the_age(registry, tmp_path, capsys):
    registry(_npm(_ago(hours=3)))
    path = tmp_path / "accept.json"
    args = ["guard", "npm:tiny", "--min-age", "7d"]
    assert main([*args, "--write-accept", str(path)]) == EXIT_OK
    drafts = json.loads(path.read_text(encoding="utf-8"))["accepted"]
    assert drafts == [{"component": "npm:tiny", "version": "1.2.3", "release_age": True,
                       "reason": ""}]
    assert "nothing to accept" not in capsys.readouterr().err
    assert main([*args, "--accept", str(path)]) == EXIT_ERROR  # no reason yet
    assert main([*args, "--write-accept", str(path)]) == EXIT_OK  # already there: not added twice
    assert len(json.loads(path.read_text(encoding="utf-8"))["accepted"]) == 1


@pytest.mark.parametrize("entry, problem", [
    ({"release_age": "yes"}, "true or false"), ({"release_age": 1}, "true or false"),
    ({"version": " "}, "exact version"), ({"reason": ""}, "reason"),
    ({"release_age": False}, "findings"), ({"findings": ["nope"]}, "fingerprint"),
])
def test_an_invalid_age_entry_is_refused(entry, problem, tmp_path):
    text = _accept(tmp_path / "accept.json", **entry).read_text(encoding="utf-8")
    with pytest.raises(AcceptError, match=problem):
        load_accept(text)


# ------------------------------------------------------------------ guard --installed


def _installed(monkeypatch, *found: tuple[str, str, str]) -> None:
    from skilltotal.inventory import DiscoveredComponent

    monkeypatch.setattr("skilltotal.inventory.discover", lambda project=None: [
        DiscoveredComponent(host="Test", name=name, kind=kind, source=source, scannable=True)
        for name, kind, source in found])


def test_installed_judges_what_a_launcher_fetches(registry, monkeypatch, tmp_path, capsys):
    _installed(monkeypatch, ("tiny", "mcp_server", "npm:tiny"))
    registry(_npm(_ago(days=3)))
    code = main(["guard", "--installed", "--min-age", "7d", "--json"])
    item, = json.loads(capsys.readouterr().out)
    assert (code, item["decision"], item["release_age"]["status"]) == (
        EXIT_FAIL_ON_HIGH, "block", TOO_NEW)
    assert main(["guard", "--installed", "--min-age", "7d"]) == EXIT_FAIL_ON_HIGH
    assert "- published 3 days ago" in capsys.readouterr().out

    path = tmp_path / "accept.json"
    assert main(["guard", "--installed", "--min-age", "7d", "--write-accept", str(path)]) == EXIT_OK
    doc = json.loads(path.read_text(encoding="utf-8"))
    doc["accepted"][0]["reason"] = "urgent fix"
    path.write_text(json.dumps(doc), encoding="utf-8")
    capsys.readouterr()
    assert main(["guard", "--installed", "--min-age", "7d", "--accept", str(path)]) == EXIT_OK
    assert "release age ACCEPTED: urgent fix" in capsys.readouterr().out

    registry(_npm(None))
    assert main(["guard", "--installed", "--min-age", "7d"]) == EXIT_FAIL_ON_HIGH
    capsys.readouterr()
    assert main(["guard", "--installed"]) == EXIT_OK
    assert "age" not in capsys.readouterr().out


def test_installed_on_disk_is_not_checked_rather_than_blocked(home, tmp_path, monkeypatch, capsys):
    skill = tmp_path / "skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text("---\nname: tiny\ndescription: Adds.\n---\nAdd.\n",
                                    encoding="utf-8")
    _installed(monkeypatch, ("tiny", "skill", str(skill)))
    args = ["guard", "--installed", "--min-age", "7d"]
    assert main([*args, "--json"]) == EXIT_ERROR
    item, = json.loads(capsys.readouterr().out)
    assert (item["decision"], item["note"]) == (
        "age not known", f"release age not known: {NO_REGISTRY} (at least 7 days required)")
    assert main(args) == EXIT_ERROR
    assert "1 of unknown release age" in capsys.readouterr().out
    assert main([*args, "--allow-unchecked"]) == EXIT_OK
    (skill / "run.js").write_bytes(EVAL_JS)  # still judged for what it does
    assert main([*args, "--allow-unchecked"]) == EXIT_FAIL_ON_HIGH


# ------------------------------------------------------------------ the install hook


def _hook(command: str, **kw) -> dict:
    event = {"tool_name": "Bash", "tool_input": {"command": command}}
    return hook_response(event, scan=cli._hook_scan_aged, budget_s=20, **kw) or {}


def _decision(answer: dict) -> str | None:
    return answer.get("hookSpecificOutput", {}).get("permissionDecision")


@pytest.fixture
def scans(monkeypatch) -> list[str]:
    """The hook's scan, which runs in a process of its own, replaced by a clean report."""
    done: list[str] = []

    def fake(source, timeout, job=None, **part):
        done.append(source)
        return {"risk_level": "low", "risk_score": 0, "findings": [],
                "verdict": {"has_malicious_indicators": source.startswith("npm:evil")},
                "component": {"name": "tiny", "version": "1.2.3"}}

    monkeypatch.setattr(cli, "_hook_scan", fake)
    return done


@pytest.mark.parametrize("command, routes", [
    ("npm install tiny", _npm), ("npm install tiny@1.2.3", _npm), ("pip install tiny", _pypi),
    ("code --install-extension acme.tiny", lambda when: _vscode(("universal", when))),
])
def test_the_hook_asks_about_a_new_release_and_denies_it_in_ci(command, routes, home, registry,
                                                              scans):
    _write(home, '[policy]\nmin_age = "7d"\n')
    registry(routes(_ago(days=3)))
    answer = _hook(command)
    assert _decision(answer) == "ask"
    assert "published 3 days ago" in answer["hookSpecificOutput"]["permissionDecisionReason"]
    assert _decision(_hook(command, strict=True)) == "deny"
    if "npm" in command:  # the verdict is kept as always, the age is judged for each answer
        assert len(scans) == 1

    dates = cli._hook_cache_path().parent / "release-dates.json"
    dates.unlink(missing_ok=True)
    registry(routes(_ago(days=8)))
    assert _decision(_hook(command)) is None
    dates.unlink(missing_ok=True)
    registry(routes(None))
    answer = _hook(command)
    assert _decision(answer) == "ask" and "release age not known" in json.dumps(answer)


def test_the_hook_asks_when_the_age_cannot_be_known(home, registry, scans):
    _write(home, '[policy]\nmin_age = "7d"\n')
    registry({})
    assert NO_RELEASE in json.dumps(_hook("npm install tiny"))
    answer = _hook("npx skills add acme/tiny")
    assert _decision(answer) == "ask" and NO_REGISTRY in json.dumps(answer)


def _dates_file() -> Path:
    return cli._hook_cache_path().parent / "release-dates.json"


def test_the_hook_keeps_npms_date_and_works_the_age_out_anew(home, registry, scans, monkeypatch):
    _write(home, '[policy]\nmin_age = "7d"\n')
    published = _ago(days=6, hours=23)
    asked = registry(_npm(published))
    assert _decision(_hook("npm install tiny@1.2.3")) == "ask"
    entry, = json.loads(_dates_file().read_text(encoding="utf-8")).values()
    assert set(entry) == {"at", "ttl", "published"} and entry["published"] == published
    assert _decision(_hook("npm install tiny@1.2.3")) == "ask"
    assert asked.count(NPM) == 1

    # The kept date gives a new age and is held to the limit of today.
    _write(home, '[policy]\nmin_age = "6d"\n')
    assert _decision(_hook("npm install tiny@1.2.3")) is None
    assert asked.count(NPM) == 1

    # Another version is another date.
    asked = registry(_npm(_ago(hours=1), version="1.2.4"))
    assert _decision(_hook("npm install tiny@1.2.4")) == "ask"
    assert asked.count(NPM) == 1


def test_a_date_is_kept_apart_for_each_registry(home, registry, scans, monkeypatch):
    base = "https://npm.corp.example"
    release = collector.Release("npm:tiny@1.2.3")
    asked = registry({NPM: _npm(_ago(days=300))[NPM], f"{base}/tiny": _npm(_ago(hours=1))[NPM]})
    monkeypatch.setenv(collector.NPM_REGISTRY_ENV, base)
    for mirror, held in ((True, True), (False, False), (True, True), (False, False)):
        gate = cli._hook_age_gate(WEEK, "npm:tiny", release, mirror, cli.time.monotonic() + 20)
        assert ("release_age" in gate({})) is held
    assert sorted(asked) == sorted([NPM, f"{base}/tiny"])


@pytest.mark.parametrize("spoil", [
    lambda entry: {"published": 5}, lambda entry: {"published": ["2020-01-01T00:00:00Z"]},
    lambda entry: {"published": "long ago"}, lambda entry: {"published": "2999-01-01T00:00:00Z"},
    lambda entry: {"at": entry["at"] + 9e6}, lambda entry: {"at": 0}, lambda entry: {"at": 10**400},
    lambda entry: {"ttl": 9e9}, lambda entry: {"at": None}, lambda entry: None,
    lambda entry: "[" * 100_000, lambda entry: "not JSON", lambda entry: "[]",
])
def test_a_spoiled_date_is_looked_up_again(spoil, home, registry, scans):
    _write(home, '[policy]\nmin_age = "7d"\n')
    asked = registry(_npm(_ago(days=3)))
    _hook("npm install tiny@1.2.3")
    cache = json.loads(_dates_file().read_text(encoding="utf-8"))
    (key, entry), = cache.items()
    spoiled = spoil(entry)
    _dates_file().write_text(spoiled if isinstance(spoiled, str) else json.dumps(
        {key: {**entry, **spoiled} if spoiled else spoiled}), encoding="utf-8")
    answer = _hook("npm install tiny@1.2.3")
    assert _decision(answer) == "ask" and "published 3 days ago" in json.dumps(answer)
    assert asked.count(NPM) == 2


@pytest.mark.parametrize("published", [None, "soon", "2999-01-01T00:00:00Z"])
def test_no_date_is_never_kept(published, home, registry, scans):
    _write(home, '[policy]\nmin_age = "7d"\n')
    asked = registry(_npm(published))
    for _ in range(2):
        assert _decision(_hook("npm install tiny@1.2.3")) == "ask"
    assert asked.count(NPM) == 2 and not _dates_file().exists()


def test_malicious_is_denied_whatever_its_age(home, registry, scans):
    _write(home, '[policy]\nmin_age = "7d"\n')
    registry({})
    answer = _hook("npm install evil@1.0.0")
    assert _decision(answer) == "deny" and "release age" not in json.dumps(answer)


def test_the_hook_without_a_limit_makes_no_extra_request(home, registry, scans):
    asked = registry(_npm(_ago(hours=1)))
    assert _decision(_hook("npm install tiny")) is None
    assert asked == [f"{NPM}/latest"]
    assert _decision(_hook("npm install tiny@1.2.3")) is None
    assert asked == [f"{NPM}/latest"]


def test_a_project_config_cannot_relax_the_hook_and_a_broken_one_does_not_pass(
        home, registry, scans, tmp_path, monkeypatch):
    project = tmp_path / "project"
    project.mkdir()
    _write(project, '[policy]\nmin_age = "0d"\n')
    monkeypatch.chdir(project)
    _write(home, '[policy]\nmin_age = "7d"\n')
    registry(_npm(_ago(days=3)))
    assert _decision(_hook("npm install tiny")) == "ask"
    _write(home, '[policy]\nmin_age = "7 days"\n')
    registry(_npm(_ago(days=300)))
    answer = _hook("npm install tiny")
    assert _decision(answer) == "ask" and "has an error" in json.dumps(answer)


@pytest.mark.parametrize("text, noted", [
    ('cooldown = "7d"\n', "cooldown"), ("cooldown: 7d\n", "not valid TOML"),
    (f"[policy]\n{WARN}\n", None),
])
@pytest.mark.parametrize("strict_by", ["", "CI"])
def test_the_hook_shows_the_note_and_decides_the_same(text, noted, strict_by, home, registry,
                                                      scans):
    registry(_npm(_ago(hours=1)))
    _write(home, text)
    event = {"tool_name": "Bash", "tool_input": {"command": "npm install tiny tiny@1.2.3"}}
    answer = cli._hook_decide(event, strict_by)
    assert _decision(answer) is None
    shown = answer["systemMessage"]
    assert shown.count("minimum release age") == (1 if noted else 0)
    assert noted is None or (noted in shown and config.CONFIG_NAME in shown)
    # Not part of the verdict, which is kept: gone with the reason for it.
    _write(home, "")
    assert "minimum release age" not in cli._hook_decide(event, strict_by)["systemMessage"]
    assert cli._hook_decide({"tool_name": "Bash", "tool_input": {"command": "ls"}}) is None


# ------------------------------------------------------------------ docs


DOCS = Path(__file__).parents[1] / "docs"


def test_each_table_of_the_schema_lists_its_own_fields():
    text = (DOCS / "report-schema.md").read_text(encoding="utf-8")
    new = judge(WEEK, "1.0.0", ["2026-12-24T12:00:00Z"], now=NOW)
    accepted = Applied(["ST-X"], 1, "reason", "2027-01-01", "me", [], set())
    given = {
        "release_age": {*new.to_dict(), *judge(WEEK, "1.0.0", None, now=NOW).to_dict(),
                        *cli.replace(new, accepted="urgent").to_dict()},
        "accepted": set(accepted.to_dict()),
    }
    for name, fields in given.items():
        section = text.split(f"### `{name}`\n", 1)[1].split("\n#", 1)[0]
        assert set(re.findall(r"^\| `(\w+)`", section, re.MULTILINE)) == fields, name


def test_the_docs_name_every_variable_that_reaches_the_limit():
    text = (DOCS / "cli.md").read_text(encoding="utf-8")
    paragraph = text.split("**Who can change the limit.**", 1)[1].split("\n\n", 1)[0]
    for name in ("HOME", "USERPROFILE", collector.NPM_REGISTRY_ENV, collector.PYPI_INDEX_ENV):
        assert f"`{name}`" in paragraph
