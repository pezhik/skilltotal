"""The minimum release age of `guard` (--min-age) and of the install hook ([policy] min_age).

Registries are stand-ins that record every request; nothing here uses the network. Dates are built
from the clock, so a release is always "3 days old" whenever the suite runs.
"""

from __future__ import annotations

import io
import json
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import skilltotal.cli as cli
from skilltotal import collector, config
from skilltotal.accept import AcceptError, load_accept
from skilltotal.agent_hook import hook_response
from skilltotal.cli import EXIT_ERROR, EXIT_FAIL_ON_HIGH, EXIT_OK, main
from skilltotal.release_age import (
    ACCEPTED,
    FUTURE,
    NO_DATE,
    NO_REGISTRY,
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
    assert after == [*before, NPM] if source.startswith("npm") else after == before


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
    if text.startswith("[policy]"):
        assert config.user_min_age() == WEEK
    else:
        with pytest.raises(config.ConfigError):
            config.user_min_age()


def test_a_config_that_has_no_limit_stays_unread(home, registry, capsys):
    registry(_npm(_ago(hours=1)))
    _write(home, 'fail_onn = "high"  # not valid; guard never read this file\n# min_age is off\n')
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

    registry(routes(_ago(days=8)))
    assert _decision(_hook(command)) is None
    registry(routes(None))
    answer = _hook(command)
    assert _decision(answer) == "ask" and "release age not known" in json.dumps(answer)


def test_the_hook_asks_when_the_age_cannot_be_known(home, registry, scans):
    _write(home, '[policy]\nmin_age = "7d"\n')
    registry({})
    assert NO_DATE in json.dumps(_hook("npm install tiny"))
    answer = _hook("npx skills add acme/tiny")
    assert _decision(answer) == "ask" and NO_REGISTRY in json.dumps(answer)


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
