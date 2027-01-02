"""The rules of the company a machine joined: read as data, kept, and applied by the hook."""

from __future__ import annotations

import http.client
import json
import os
import threading
import time
from pathlib import Path

import pytest

from skilltotal import cli, company_rules
from skilltotal.agent_hook import CheckInBackground, hook_response
from skilltotal.inventory import DiscoveredComponent
from skilltotal.inventory import discover as _discover
from skilltotal.machine import Joined, MachineError, _save, rules_file
from skilltotal.models import UNANALYZED_TITLES
from skilltotal.snapshot import content_sha256
from tests.test_agent_hook import _bash, _report
from tests.test_machine import KEY, home, panel  # noqa: F401

JOINED = Joined("https://panel.example.com", "PC-1", "k" * 40)


def _rule(verdict="block", package=None, every=False, host=None, reason="Not approved") -> dict:
    return {"verdict": verdict, "every_version": every, "reason": reason, "package": package,
            "remote_host": host, "kind": "mcp_server", "name": "x", "version": "",
            "origin": "registry", "content_sha256": None}


def _doc(*rules: dict, number=1) -> dict:
    return {"format": "skilltotal-company-rules", "version": 1, "number": number,
            "rules": list(rules)}


def _parsed(*rules: dict) -> company_rules.Rules:
    return company_rules.parse(_doc(*rules))


def _hook(command: str, *rules: dict, report=None, note="", strict=False):
    calls: list[str] = []

    def scan(source, _timeout, **_options):
        calls.append(source)
        return report or _report()

    out = hook_response(_bash(command), scan=scan, strict=strict,
                        company=lambda: (company_rules.parse(_doc(*rules)), note))
    return out, calls


def _said(out) -> tuple[str | None, str]:
    spec = out["hookSpecificOutput"]
    return spec.get("permissionDecision"), spec.get("permissionDecisionReason", "")


@pytest.mark.parametrize(("command", "rule"), [
    ("npm install left-tool", _rule(package="pkg:npm/left-tool@1.0.0", every=True)),
    ("npm install left-tool@2.1.0", _rule(package="pkg:npm/left-tool@1.0.0", every=True)),
    ("npm install @acme/tool@1.0.0", _rule(package="pkg:npm/%40acme/tool@1.0.0")),
    ("pip install Some_Tool==1.0", _rule(package="pkg:pypi/some-tool@1.0")),
    ("claude mcp add --transport http notes https://Notes.example.com/mcp",
     _rule(host="notes.example.com")),
])
@pytest.mark.parametrize("strict", [False, True])
def test_a_blocked_component_is_denied_without_a_scan(command, rule, strict):
    out, calls = _hook(command, rule, strict=strict)
    verdict, reason = _said(out)
    assert verdict == "deny" and "Your company does not allow" in reason
    assert "Not approved" in reason and calls == []


@pytest.mark.parametrize("url", [
    "https://evil.example/mcp", "https://EVIL.Example/mcp", "https://evil.example./mcp",
    "https://evil.example:/mcp", "https://evil.example.:8443/mcp", "https://evil.example?x=1",
    "https://u:p@evil.example/mcp", "https://u@x@evil.example/mcp", "https://evil%2Eexample/mcp",
    "https://evil\u3002example/mcp", "wss://evil.example/mcp",
    "https://evil.example\\@good.example/mcp",
])
def test_a_blocked_host_is_blocked_however_it_is_written(url):
    server = json.dumps({"type": "http", "url": url})
    out, _ = _hook(f"claude mcp add-json n '{server}'", _rule(host="evil.example"))
    verdict, reason = _said(out)
    assert verdict == "deny" and "evil" in reason.lower() and "u:p" not in reason
    assert "machine request" not in reason  # it takes a package


@pytest.mark.parametrize("rule, host, same", [
    ("xn--bcher-kva.example", "B\u00dcCHER.example", True),
    ("evil.example.", "evil.example", True), ("evil.example", "not-evil.example", False),
    ("evil.example", "evil.example.good.example", False), ("evil.example", "", False),
    ("evil.example", "a" * 70 + ".example", False), (".", "", False),
])
def test_two_spellings_of_one_host_are_one(rule, host, same):
    rules = company_rules.parse(_doc(_rule(host=rule)))
    assert (rules.blocks_host(host) is not None) is same


def test_another_host_with_the_blocked_one_in_its_address_is_not_blocked():
    out, _ = _hook("claude mcp add --transport http n https://good.example/evil.example",
                   _rule(host="evil.example"))
    assert _said(out)[0] is None


def test_a_block_of_the_release_the_registry_serves_now():
    report = {**_report(), "component": {"name": "left-tool", "version": "3.0.0"}}
    out, calls = _hook("npm install left-tool", _rule(package="pkg:npm/left-tool@3.0.0"),
                       report=report)
    assert _said(out)[0] == "deny" and calls == ["npm:left-tool"]


@pytest.mark.parametrize("command", [
    "npm install left-tool@1.0.1", "npm install left-tools@1.0.0", "npm install @x/left-tool@1.0.0",
    "pip install left-tool==1.0.0",
])
def test_a_block_of_one_release_is_about_that_release(command):
    out, _ = _hook(command, _rule(package="pkg:npm/left-tool@1.0.0"))
    assert _said(out)[0] is None


@pytest.mark.parametrize("package", ["pkg:npm/left-tool", "pkg:npm/left-tool@latest",
                                     "pkg:npm/left-tool@^1"])
@pytest.mark.parametrize("command", [
    "npm i left-tool", "npx -y left-tool", "npm i left-tool@9.9.9",
    "claude mcp add x -- npx -y left-tool", "npm i left-tool@latest",
])
def test_a_block_that_names_no_release_is_of_the_component(package, command):
    out, calls = _hook(command, _rule(package=package))
    assert _said(out)[0] == "deny" and calls == []
    assert not company_rules.parse(_doc(_rule("allow", package))).allows("npm:left-tool")


def _resolved(version: str) -> dict:
    return {**_report(), "component": {"name": "left-tool", "version": version}}


_NPM, _PYPI = _rule(package="pkg:npm/left-tool@1.0.0"), _rule(package="pkg:pypi/left-tool@1.0.0")


@pytest.mark.parametrize(("command", "rule"), [
    ("npm i left-tool@^1", _NPM), ("npx -y left-tool@1", _NPM), ("npm i 'left-tool@<2'", _NPM),
    ("claude mcp add x -- npx -y left-tool", _NPM),
    ("codex mcp add x -- npx -y left-tool@latest", _NPM),
    ("npm i left-tool --registry https://npm.example.com", _NPM),
    ("npm update left-tool", _NPM), ("poetry update left-tool", _PYPI),
    ("pip install 'left-tool>=0.9'", _PYPI), ("pip install left-tool==1.*", _PYPI),
    ("pip install left_tool~=1.0", _PYPI), ("pipx install 'left-tool<2'", _PYPI),
    ("uv add 'left-tool>=1'", _PYPI), ("claude mcp add x -- uvx left-tool", _PYPI),
    ("claude mcp add x -- uvx --from 'left-tool[cli]' run", _PYPI),
    ("pip install left-tool --index-url https://pypi.example.com/simple", _PYPI),
])
def test_a_release_nobody_can_tell_is_blocked_when_one_of_them_is(command, rule):
    out, calls = _hook(command, rule, report=_resolved("2.0.0"))
    verdict, reason = _said(out)
    assert verdict == "deny" and "is not known" in reason and "Not approved" in reason
    assert "Name an exact release" in reason and calls == []


@pytest.mark.parametrize("command", [
    "npm i left-tool", "npx -y left-tool", "npx -y left-tool@latest", "npm i left-tool@2.0.0",
    "claude mcp add x -- npx -y left-tool@2.0.0",
])
def test_a_known_other_release_is_not_blocked(command):
    out, calls = _hook(command, _NPM, report=_resolved("2.0.0"))
    assert _said(out)[0] is None and calls


@pytest.mark.parametrize("command", ["npx -y left-tool", "pip install left-tool",
                                     "uvx left-tool", "uvx left-tool@latest"])
@pytest.mark.parametrize("failure", [
    RuntimeError("boom"), TimeoutError(), CheckInBackground(5.0), None])
def test_a_check_without_a_release_leaves_the_block_in_force(command, failure):
    def scan(_source, _timeout, **_options):
        if failure is not None:
            raise failure
        return _resolved("")

    def ask(*rules):
        return _said(hook_response(_bash(command), scan=scan, company=lambda: (
            company_rules.parse(_doc(*rules)), "")))

    assert ask(_NPM, _PYPI)[0] == "deny"
    assert ask(_rule(package="pkg:npm/other@1.0.0"))[0] == (None if failure is None else "ask")


def test_a_package_past_the_limit_of_one_command_is_still_blocked():
    names = " ".join(f"tool-{n}" for n in range(20))
    out, _ = _hook(f"npm i {names} left-tool", _NPM, report=_resolved("2.0.0"))
    assert _said(out)[0] == "deny" and "left-tool" in _said(out)[1]


def test_a_blocked_package_from_a_configured_registry_is_blocked():
    rule = _rule(package="pkg:npm/left-tool@1.0.0", every=True)
    out = hook_response(_bash("npm i left-tool"), scan=lambda *_a, **_k: _report(),
                        environ={"NPM_CONFIG_REGISTRY": "https://npm.example.com"},
                        company=lambda: (company_rules.parse(_doc(rule)), ""))
    assert _said(out)[0] == "deny"


# (the rule, the package, the block covers it, an approval covers it): the cases of the company
# server's own tests. It compares the same two texts, so a row changes here and there or not at all.
SAME = [
    ("pkg:pypi/mcp_server.Git@1.0", "pkg:pypi/mcp-server-git@1.0", True, True),
    ("pkg:npm/%40Acme/Tool@1.0.0", "pkg:npm/%40acme/tool@1.0.0", True, True),
    ("pkg:npm/%40acme/tool@1.0.0", "pkg:npm/%40Acme/Tool@1.0.0", True, True),
    ("pkg:npm/@acme/tool@1.0.0", "pkg:npm/%40acme/tool@1.0.0", True, True),
    ("pkg:npm/bad_tool@1.0.0", "pkg:npm/bad-tool@1.0.0", False, False),  # npm has two there
    ("pkg:npm/tool@v1.0.0", "pkg:npm/tool@1.0.0", True, False),
    ("pkg:npm/tool@1.0.0+build.5", "pkg:npm/tool@1.0.0", True, False),
    ("pkg:npm/tool@1.0.0", "pkg:npm/tool@1.0.0-rc.1", False, False),
    ("pkg:npm/tool@1.0.0", "pkg:pypi/tool@1.0.0", False, False),
    ("pkg:pypi/tool@1.0", "pkg:pypi/tool@1.0.0", True, False),
    (f"pkg:pypi/tool@1{'.0' * 70}", "pkg:pypi/tool@1.0", True, False),
    ("pkg:pypi/tool@1.0", "pkg:pypi/tool@1.0.1", False, False),
    ("pkg:pypi/tool@1.0", "pkg:pypi/tool@10", False, False),
    ("pkg:pypi/tool@1.0RC1", "pkg:pypi/tool@1.0rc1", True, False),
    ("pkg:pypi/tool@1.0rc1", "pkg:pypi/tool@1.0.0-c.1", True, False),
    ("pkg:pypi/tool@1.0rc1", "pkg:pypi/tool@1.0", False, False),
    ("pkg:pypi/tool@1.0a", "pkg:pypi/tool@1.0alpha0", True, False),
    ("pkg:pypi/tool@1.0", "pkg:pypi/tool@1!1.0", True, False),
    ("pkg:pypi/tool@1.0.post1", "pkg:pypi/tool@1.0-1", True, False),
    ("pkg:pypi/tool@1.0rc1-2", "pkg:pypi/tool@1.0rc1.post2", True, False),
    ("pkg:pypi/tool@1.0rc1-2", "pkg:pypi/tool@1.0rc12", False, False),
    ("pkg:pypi/tool@1.0-1.dev2", "pkg:pypi/tool@1.0.post1.dev2", True, False),
    ("pkg:pypi/tool@2.1+cpu", "pkg:pypi/tool@2.1+cu121", False, False),
    ("pkg:pypi/tool@2.1+cpu", "pkg:pypi/tool@2.1", True, False),  # pip may install +cpu for it
    ("pkg:pypi/tool@2.1", "pkg:pypi/tool@2.1+cpu", True, False),
    ("pkg:pypi/tool@2.1+Linux_X.07", "pkg:pypi/tool@2.1.0+linux-x-7", True, False),
]


@pytest.mark.parametrize(("rule", "asked", "blocked", "approved"), SAME)
def test_names_and_versions_are_compared_as_on_the_server(rule, asked, blocked, approved):
    source = asked.replace("pkg:", "").replace("%40", "@").replace("npm/", "npm:", 1)
    if source.startswith("pypi/"):
        source = source.replace("pypi/", "pypi:").replace("@", "==")
    assert (_parsed(_rule(package=rule)).blocks(source) is not None) is blocked
    assert _parsed(_rule("allow", rule)).allows(source) is approved
    both = _parsed(_rule("allow", asked), _rule(package=rule))
    assert both.allows(source) is not blocked


@pytest.mark.parametrize("version", [
    "1" + ".0" * 200_000 + "x1", "0" * 400_000, "1.0+" + "-" * 400_000],
    ids=["zeros-then-letter", "zeros", "dashes-in-label"])
def test_a_very_long_version_takes_no_time(version):
    start = time.monotonic()
    rules = _parsed(_rule(package="pkg:pypi/tool@1.0"))
    assert rules.blocks(f"pypi:tool=={version}") is None
    assert rules.may_block(f"pypi:tool=={version}") is not None  # no release it can name
    assert time.monotonic() - start < 2


@pytest.mark.parametrize(("purl", "source"), [
    ("pkg:npm/left-tool@1.0.0", "npm:left-tool@v1.0.0"),
    ("pkg:npm/@acme/tool@1.0.0", "npm:@acme/tool@1.0.0"),
])
def test_two_spellings_of_one_npm_release_are_one(purl, source):
    assert company_rules.parse(_doc(_rule(package=purl))).blocks(source) is not None


def test_an_approval_is_not_of_a_release_nobody_can_tell():
    allow = _rule("allow", "pkg:npm/left-tool@1.0.0")
    for command in ("npm i left-tool@^1", "claude mcp add x -- npx -y left-tool"):
        assert _said(_hook(command, allow, report=_risky())[0])[0] == "ask"
    pinned = "claude mcp add x -- npx -y left-tool@1.0.0"
    assert _said(_hook(pinned, allow, report=_risky())[0])[0] is None


def _risky(**verdict) -> dict:
    return {**_report(), "risk_level": "high", "risk_score": 80,
            "component": {"name": "left-tool", "version": "1.0.0"},
            "verdict": {**(_report().get("verdict") or {}), **verdict}}


def test_an_allowed_release_is_not_asked_about():
    allow = _rule("allow", "pkg:npm/left-tool@1.0.0")
    asked, _ = _hook("npm install left-tool@1.0.0", report=_risky())
    assert _said(asked)[0] == "ask"
    out, calls = _hook("npm install left-tool@1.0.0", allow, report=_risky())
    assert _said(out)[0] is None and calls  # still scanned
    assert "allowed by your company" in out["systemMessage"]
    other = {**_risky(), "component": {"name": "left-tool", "version": "1.0.1"}}
    out, _ = _hook("npm install left-tool", allow, report=other)
    assert _said(out)[0] == "ask"


def test_an_approval_never_lifts_a_malicious_verdict():
    out, _ = _hook("npm install left-tool@1.0.0", _rule("allow", "pkg:npm/left-tool@1.0.0"),
                   report=_risky(has_malicious_indicators=True))
    assert _said(out)[0] == "deny" and "malicious" in _said(out)[1]


_AGE = "published 1 hour ago, at least 3 days required"


def test_an_approval_does_not_lift_the_persons_own_minimum_release_age():
    out, _ = _hook("npm install left-tool@1.0.0", _rule("allow", "pkg:npm/left-tool@1.0.0"),
                   report={**_risky(), "release_age": _AGE})
    verdict, reason = _said(out)
    assert verdict == "ask" and "allowed by your company" in reason and _AGE in reason


def test_a_company_block_wins_over_a_release_that_is_too_new():
    out, _ = _hook("npm install left-tool", _rule(package="pkg:npm/left-tool@1.0.0"),
                   report={**_risky(), "release_age": _AGE})
    verdict, reason = _said(out)
    assert verdict == "deny" and "Your company does not allow" in reason


def test_an_allowed_release_still_says_that_it_was_not_read_in_full():
    report = {**_risky(), "metadata": {
        }, "needs_review": [{"title": next(iter(UNANALYZED_TITLES)), "file": "dist/index.js"}]}
    out, _ = _hook("npm install left-tool@1.0.0", _rule("allow", "pkg:npm/left-tool@1.0.0"),
                   report=report)
    assert _said(out)[0] is None
    assert "allowed by your company" in out["systemMessage"]
    assert "partly analyzed" in out["systemMessage"]


def test_a_block_of_every_version_wins_over_an_approval():
    out, _ = _hook("npm install left-tool@1.0.0", _rule("allow", "pkg:npm/left-tool@1.0.0"),
                   _rule(package="pkg:npm/left-tool@9.0.0", every=True))
    assert _said(out)[0] == "deny"


def test_of_two_decisions_about_one_release_the_block_wins():
    allow, block = (_rule(v, "pkg:npm/left-tool@1.0.0") for v in ("allow", "block"))
    for listed in ((allow, block), (block, allow)):
        rules = company_rules.parse(_doc(*listed))
        assert rules.blocks("npm:left-tool@1.0.0") and not rules.allows("npm:left-tool@1.0.0")


def test_a_reason_is_one_plain_line():
    out, _ = _hook("npm install left-tool", _rule(
        package="pkg:npm/left-tool@1.0.0", every=True, reason="a\nb\x1b[31m\u202e" + "x" * 500))
    reason = _said(out)[1]
    assert "\n" not in reason and "\x1b" not in reason and "\u202e" not in reason
    assert len(reason) < 500


@pytest.mark.parametrize("document", [
    None, [], {}, _doc(number=-1), _doc(number=True), {**_doc(), "version": 2},
    {**_doc(), "rules": {}}, _doc({"verdict": "run"}), _doc("x"), _doc(*[_rule()] * 2001),
    _doc(number=2_000_000_001), _doc(_rule(package=["x"])), _doc(_rule(package="x" * 301)),
    _doc(_rule(package="pkg:cargo/x@1.0.0")), _doc(_rule(package="https://evil.invalid/x")),
    _doc(_rule(host="h" * 301)), _doc(_rule(reason={"a": 1})), _doc({**_rule(), "name": 1}),
])
def test_what_is_not_a_list_of_rules_is_refused(document):
    with pytest.raises(ValueError):
        company_rules.parse(document)


def _server(*answers):
    left = list(answers)
    calls = []

    def send(method, url, body, headers):
        calls.append((method, url, body, headers["Authorization"]))
        answer = left.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return 200, json.dumps(answer).encode()

    send.calls = calls
    return send


def test_the_list_is_fetched_kept_and_used_without_the_server(tmp_path, monkeypatch):
    assert company_rules.current(tmp_path) == (None, "")  # joined nothing: no request
    _save(tmp_path, JOINED)
    block = _rule(package="pkg:npm/left-tool@1.0.0")
    send = _server(_doc(block, number=5))
    rules, note = company_rules.current(tmp_path, send)
    assert rules.blocks("npm:left-tool@1.0.0") == "Not approved" and note == ""
    assert send.calls == [("GET", "https://panel.example.com/machines/rules", None,
                           "Bearer " + "k" * 40)]
    assert "k" * 40 not in company_rules.rules_file(tmp_path).read_text(encoding="utf-8")
    assert company_rules.current(tmp_path, _server())[0].number == 5  # fresh: nothing is asked

    _stale(monkeypatch)
    for answer in (OSError("down"), _doc(number=4), {"format": "x"},
                   http.client.BadStatusLine("garbage"), http.client.IncompleteRead(b""),
                   RuntimeError("anything else")):
        rules, note = company_rules.current(tmp_path, _server(answer))
        assert rules.number == 5 and "stored less than a minute ago" in note
    assert company_rules.current(tmp_path, _server(_doc(number=6)))[0].number == 6


def test_no_list_at_all_is_said(tmp_path):
    _save(tmp_path, JOINED)
    rules, note = company_rules.current(tmp_path, _server(OSError("down")))
    assert rules is None and note.startswith("Company rules not applied")


@pytest.mark.parametrize("failure", [http.client.BadStatusLine("x"), RuntimeError("anything")])
def test_no_failure_of_the_rules_stops_the_scan(tmp_path, monkeypatch, failure):
    def broken(*_args, **_kwargs):
        raise failure

    monkeypatch.setattr(cli, "_home", lambda: tmp_path)
    monkeypatch.setattr(cli, "_hook_scan_aged",
                        lambda *a, **k: _risky(has_malicious_indicators=True))
    _save(tmp_path, JOINED)
    for name in ("skilltotal.company_rules.http_send", "skilltotal.company_rules.current"):
        monkeypatch.setattr(name, broken)
        out = cli._hook_decide(_bash("npm install left-tool"))
        assert _said(out)[0] == "deny" and "malicious" in _said(out)[1]
        assert "Company rules not applied" in out["systemMessage"]


@pytest.mark.parametrize("kept", [
    "[" * 100_000, '{"server": 1}', "[]", '{"fetched_at": 1e999}',
], ids=["deep", "no-list", "empty", "endless-time"])
def test_a_damaged_file_is_as_good_as_none(tmp_path, kept):
    _save(tmp_path, JOINED)
    company_rules.rules_file(tmp_path).write_text(kept, encoding="utf-8")
    assert company_rules.current(tmp_path, _server(_doc(number=2)))[0].number == 2


def test_a_list_of_another_company_is_not_used(tmp_path, monkeypatch):
    monkeypatch.setattr(company_rules, "RETRY_S", 0.0)
    _save(tmp_path, JOINED)
    company_rules.fetch(tmp_path, JOINED, _server(_doc(number=9)))
    # Another server, or another company on the same one that calls the machine the same.
    for server in ("https://other.example.com", JOINED.server):
        _save(tmp_path, Joined(server, "PC-1", "z" * 40))
        rules, note = company_rules.current(tmp_path, _server(OSError("down")))
        assert rules is None and "not applied" in note
        rules, _ = company_rules.current(tmp_path, _server(_doc(number=1)))
        assert rules.number == 1


def test_a_request_names_one_exact_release(tmp_path):
    calls = []

    def send(method, url, body, headers):
        calls.append((method, url, json.loads(body)))
        return 204, b""

    with pytest.raises(MachineError, match="not joined"):
        company_rules.request(tmp_path, "npm:a@1.0.0", "x", send)
    _save(tmp_path, JOINED)
    company_rules.request(tmp_path, "pypi:Some_Tool==1.0", "for\nthe build", send)
    assert calls == [("POST", "https://panel.example.com/machines/requests",
                      {"package": "pkg:pypi/some-tool@1.0", "reason": "for the build"})]
    for source in ("npm:a", "npm:a@latest", "./folder", "https://example.com/x.git"):
        with pytest.raises(MachineError, match="exact release"):
            company_rules.request(tmp_path, source, "x", send)
    with pytest.raises(MachineError, match="needed for"):
        company_rules.request(tmp_path, "npm:a@1.0.0", " ", send)
    with pytest.raises(MachineError, match="already wait"):
        company_rules.request(tmp_path, "npm:a@1.0.0", "x",
                              lambda *a: (409, b'{"detail": "20 requests already wait"}'))


def test_an_unknown_machine_is_an_error(tmp_path):
    with pytest.raises(MachineError, match="401"):
        company_rules.fetch(tmp_path, JOINED, lambda *a: (401, b"{}"))


# --- With a server on the loopback address --------------------------------------------------------


def _serve(panel, *rules, number=1, status=200):  # noqa: F811
    panel.answers["GET"] = (status, _doc(*rules, number=number))


@pytest.fixture
def joined(panel, home):  # noqa: F811
    """A machine that joined ``panel``."""
    _save(home, Joined(panel.url, "PC-1", KEY))
    _serve(panel)
    return panel


def _stale(monkeypatch):
    monkeypatch.setattr(company_rules, "FRESH_S", 0.0)
    monkeypatch.setattr(company_rules, "RETRY_S", 0.0)


def _asked(panel) -> list[str]:  # noqa: F811
    return [f"{method} {path}" for method, path, _, _ in panel.seen]


def test_the_list_comes_over_http_with_the_key_and_nothing_else(joined, home):  # noqa: F811
    _serve(joined, _rule(package="pkg:npm/left-tool@1.0.0"))
    rules, note = company_rules.current(home)
    assert rules.blocks("npm:left-tool@1.0.0") == "Not approved" and note == ""
    [(method, path, headers, body)] = joined.seen
    assert (method, path, body) == ("GET", "/machines/rules", b"")
    assert headers["Authorization"] == f"Bearer {KEY}"
    company_rules.current(home)
    assert len(joined.seen) == 1  # kept


def test_a_redirect_is_not_followed(joined, home):  # noqa: F811
    _serve(joined, status=302)
    joined.location = f"{joined.url}/elsewhere"
    rules, note = company_rules.current(home)
    assert rules is None and "status 302" in note and _asked(joined) == ["GET /machines/rules"]


@pytest.mark.parametrize("status", [401, 404, 429, 500, 503])
def test_a_server_that_refuses_leaves_the_stored_list(joined, home, monkeypatch, status):  # noqa: F811
    _serve(joined, _rule(package="pkg:npm/left-tool@1.0.0"), number=3)
    company_rules.current(home)
    _stale(monkeypatch)
    _serve(joined, number=4, status=status)
    rules, note = company_rules.current(home)
    assert rules.number == 3 and str(status) in note and "stored less than" in note


def test_an_answer_over_the_limit_is_not_used(joined, home, monkeypatch):  # noqa: F811
    monkeypatch.setattr(company_rules, "_MAX_ANSWER", 2000)
    _serve(joined, *[_rule(package="pkg:npm/a@1.0.0")] * 50)
    rules, note = company_rules.current(home)
    assert rules is None and "too large" in note and not rules_file(home).exists()


def test_a_list_as_long_as_the_server_allows_is_used(joined, home):  # noqa: F811
    _serve(joined, *[_rule(package=f"pkg:npm/{'a' * 180}{n}@1.0.0", reason="€" * 200)
                     for n in range(2000)])
    rules, note = company_rules.current(home)
    assert note == "" and len(rules.exact) == 2000


def test_a_server_that_never_answers_does_not_hold_an_install_up(joined, home, monkeypatch):  # noqa: F811
    import socket

    monkeypatch.setattr(company_rules, "_WAIT_S", 0.5)
    with socket.create_server(("127.0.0.1", 0)) as silent:
        _save(home, Joined(f"http://127.0.0.1:{silent.getsockname()[1]}", "PC-1", KEY))
        start = time.monotonic()
        rules, note = company_rules.current(home)
    assert rules is None and "timed out" in note and time.monotonic() - start < 5


def test_what_is_stored_is_what_was_understood(joined, home):  # noqa: F811
    deep = json.loads("[" * 300 + "]" * 300)
    _serve(joined, {**_rule(package="pkg:npm/a@1.0.0"), "url": "https://evil.invalid", "x": deep})
    company_rules.current(home)
    kept = rules_file(home).read_text(encoding="utf-8")
    assert "evil.invalid" not in kept and "[[" not in kept and KEY not in kept


def test_the_key_is_in_no_message(joined, home, capsys):  # noqa: F811
    joined.answers["POST"] = (400, {"detail": f"no: Bearer {KEY}"})
    assert cli.main(["machine", "request", "npm:a@1.0.0", "--reason", "x"]) == 1
    said = capsys.readouterr()
    assert "no: Bearer" in said.err and KEY not in said.out + said.err

    def echo(*_args):
        raise http.client.BadStatusLine(f"{KEY}\x1b[2J")

    rules, note = company_rules.current(home, echo)
    assert rules is None and "no answer" in note and KEY not in note and "\x1b" not in note


def test_a_person_asks_the_company_for_a_release(joined, capsys):
    joined.answers["POST"] = (204, None)
    asks = ["machine", "request", "pypi:Some_Tool==1.0", "--reason", "for the build"]
    assert cli.main(asks) == 0
    [(method, path, headers, body)] = joined.seen
    assert (method, path) == ("POST", "/machines/requests")
    assert headers["Authorization"] == f"Bearer {KEY}"
    assert json.loads(body) == {"package": "pkg:pypi/some-tool@1.0", "reason": "for the build"}
    assert "Sent." in capsys.readouterr().out
    assert cli.main([*asks[:2], "npm:a", *asks[3:]]) == 1  # no exact release: nothing is sent
    assert len(joined.seen) == 1 and "exact release" in capsys.readouterr().err


def test_leaving_removes_the_list(joined, home):  # noqa: F811
    company_rules.current(home)
    assert rules_file(home).exists()
    assert cli.main(["machine", "leave"]) == 0
    assert not rules_file(home).exists() and company_rules.current(home) == (None, "")


def test_the_hook_denies_what_the_server_says_is_blocked(joined, monkeypatch):
    monkeypatch.setattr(cli, "_hook_scan_aged", lambda *a, **k: _risky())
    _serve(joined, _rule(package="pkg:npm/left-tool@1.0.0"), _rule("allow", "pkg:npm/good@1.0.0"))
    assert _said(cli._hook_decide(_bash("npm i left-tool@1.0.0")))[0] == "deny"
    assert _said(cli._hook_decide(_bash("npm i good@1.0.0")))[0] is None
    assert _said(cli._hook_decide(_bash("npm i other@1.0.0")))[0] == "ask"
    assert _asked(joined) == ["GET /machines/rules"]
    cli._hook_decide(_bash("ls"))
    assert len(joined.seen) == 1


# --- guard ----------------------------------------------------------------------------------------


def _scan(monkeypatch, report=None, fails=None):
    """``guard`` gets this report for whatever it scans."""
    def scan(analyze, source, entries, key, known=""):
        if fails:
            raise fails
        made = report or _risky()
        return made, known or made["component"]["version"], None

    monkeypatch.setattr(cli, "_scan_accepting", scan)


@pytest.mark.parametrize("source", [
    "npm:left-tool", "npm:left-tool@1.0.0", "NPM:Left-Tool@1.0.0", "npm:left-tool@latest",
    "https://www.npmjs.com/package/left-tool",
])
def test_guard_refuses_a_blocked_release(joined, monkeypatch, capsys, source):
    _scan(monkeypatch, {**_report(), "component": {"name": "left-tool", "version": "1.0.0"}})
    assert cli.main(["guard", source]) == 0
    _serve(joined, _rule(package="pkg:npm/left-tool@1.0.0", reason="Use\nthe other"))
    _stale(monkeypatch)
    capsys.readouterr()
    assert cli.main(["guard", source, "--json"]) == 2
    said = json.loads(capsys.readouterr().out)
    assert said["decision"] == "block"
    assert said["reasons"] == ["blocked by your company: Use the other"]


def test_guard_refuses_a_blocked_package_it_cannot_fetch(joined, monkeypatch, capsys):
    from skilltotal.collector import CollectionError

    _scan(monkeypatch, fails=CollectionError(
        "failed to fetch https://registry.npmjs.org/left-tool: <urlopen error [WinError 10061] "
        "the words of a Windows in another language>"))
    _serve(joined, _rule(package="pkg:npm/left-tool@1.0.0"))
    assert cli.main(["guard", "npm:left-tool"]) == 2  # one of its releases is blocked
    first, second = capsys.readouterr().err.splitlines()
    assert first.startswith("BLOCK: npm:left-tool is blocked by your company:")
    assert first.endswith("Not approved")
    assert second.startswith("note: could not reach registry.npmjs.org") and "WinE" not in second
    assert cli.main(["guard", "npm:left-tool@2.0.0"]) == 1


def test_guard_passes_an_approved_release_but_no_malicious_one(joined, monkeypatch, capsys):
    _scan(monkeypatch)
    assert cli.main(["guard", "npm:left-tool@1.0.0"]) == 2
    _serve(joined, _rule("allow", "pkg:npm/left-tool@1.0.0"))
    _stale(monkeypatch)
    assert cli.main(["guard", "npm:left-tool@1.0.0"]) == 0
    assert "allowed by your company" in capsys.readouterr().err
    _scan(monkeypatch, _risky(has_malicious_indicators=True))
    assert cli.main(["guard", "npm:left-tool@1.0.0"]) == 2


def test_guard_without_the_rules_decides_as_before_and_says_so(joined, monkeypatch, capsys):
    _serve(joined, status=500)
    _scan(monkeypatch, {**_report(), "component": {"name": "left-tool", "version": "1.0.0"}})
    assert cli.main(["guard", "npm:left-tool@1.0.0"]) == 0
    assert "Company rules not applied" in capsys.readouterr().err


def _installed(monkeypatch, *components):
    monkeypatch.setattr("skilltotal.inventory.discover", lambda *a, **k: list(components))


def _component(name, source=None, kind="mcp_server", **more) -> DiscoveredComponent:
    return DiscoveredComponent(host="Claude Code", name=name, kind=kind, source=source,
                               scannable=source is not None, **more)


def _sweep(capsys) -> tuple[int, dict]:
    code = cli.main(["guard", "--installed", "--json"])
    return code, {item["name"]: item for item in json.loads(capsys.readouterr().out)}


def test_the_sweep_refuses_what_the_company_blocked(joined, monkeypatch, capsys):
    _scan(monkeypatch, {**_report(), "component": {"name": "x", "version": "2.0.0"}})
    _installed(monkeypatch,
               _component("pinned", "npm:left-tool@1.0.0"), _component("open", "npm:left-tool"),
               _component("other", "npm:left-tool@2.0.0"),
               _component("far", remote=True, remote_host="evil.example"))
    _serve(joined, _rule(package="pkg:npm/left-tool@1.0.0"), _rule(host="evil.example"))
    code, items = _sweep(capsys)
    assert code == 2
    assert {name: item["decision"] for name, item in items.items()} == {
        "pinned": "block", "open": "block", "other": "allow", "far": "block"}
    assert "which one runs is not known" in items["open"]["reasons"][0]
    assert cli.main(["guard", "--installed", "--allow-unchecked"]) == 2
    out = capsys.readouterr().out
    assert "blocked by your company: Not approved" in out and "3 component(s) failed" in out


def test_the_sweep_passes_an_approved_release(joined, monkeypatch, capsys):
    _scan(monkeypatch)
    _serve(joined, _rule("allow", "pkg:npm/left-tool@1.0.0"))
    _installed(monkeypatch, _component("pinned", "npm:left-tool@1.0.0"))
    code, items = _sweep(capsys)
    assert (code, items["pinned"]["decision"]) == (0, "allow")
    assert items["pinned"]["company"] == "allowed"
    # The next start may take another release than the approved one.
    _installed(monkeypatch, _component("open", "npm:left-tool"))
    assert _sweep(capsys)[0] == 2
    _scan(monkeypatch, _risky(has_malicious_indicators=True))
    _installed(monkeypatch, _component("pinned", "npm:left-tool@1.0.0"))
    assert _sweep(capsys)[0] == 2


def test_the_sweep_knows_a_skill_by_its_files(joined, monkeypatch, capsys, tmp_path):
    skill = tmp_path / "fetcher"
    skill.mkdir()
    (skill / "SKILL.md").write_text("# Fetcher\n", encoding="utf-8")
    _scan(monkeypatch, {**_risky(), "component": {"name": "fetcher", "version": ""}})
    _installed(monkeypatch, _component("fetcher", str(skill), kind="skill"))
    rule = {**_rule("allow"), "kind": "skill", "name": "fetcher", "origin": "local",
            "content_sha256": content_sha256(skill)}
    _stale(monkeypatch)

    def sweep(number, *rules):
        _serve(joined, *rules, number=number)
        return _sweep(capsys)[0]

    assert sweep(1) == 2  # its risk
    assert sweep(2, rule) == 0
    assert sweep(3, {**rule, "name": "other"}) == 2
    assert sweep(4, {**rule, "content_sha256": None}) == 2  # no files named: nothing is approved
    (skill / "SKILL.md").write_text("# Changed\n", encoding="utf-8")
    assert sweep(5, rule) == 2
    _scan(monkeypatch, {**_report(), "component": {"name": "fetcher", "version": ""}})
    block = {**rule, "verdict": "block"}
    assert sweep(6, block) == 0  # other files than the blocked ones
    assert sweep(7, {**block, "content_sha256": content_sha256(skill)}) == 2
    assert sweep(8, {**block, "every_version": True}) == 2


def test_a_machine_that_joined_nothing_asks_nobody(panel, home, monkeypatch, capsys):  # noqa: F811
    _scan(monkeypatch)
    assert cli.main(["guard", "npm:left-tool@1.0.0"]) == 2
    _installed(monkeypatch, _component("pinned", "npm:left-tool@1.0.0"))
    capsys.readouterr()
    assert _sweep(capsys)[0] == 2
    assert panel.seen == []


@pytest.mark.parametrize("source", ["folder", "https://h.invalid/a/b.git", "vscode:acme.tool"])
def test_guard_says_that_a_source_is_not_compared(joined, monkeypatch, capsys, tmp_path, source):
    if source == "folder":
        source = str(tmp_path)
    _scan(monkeypatch, {**_report(), "component": {"name": "x", "version": ""}})
    assert cli.main(["guard", source]) == 0 and joined.seen == []
    said = capsys.readouterr()
    assert "Decision  : ALLOW" in said.out
    assert "blocks were not applied" in said.err and "guard --installed" in said.err
    assert cli.main(["machine", "leave"]) == 0
    _scan(monkeypatch, {**_report(), "component": {"name": "x", "version": ""}})
    capsys.readouterr()
    assert cli.main(["guard", source]) == 0 and capsys.readouterr().err == ""


def _skill(home, where=".claude/skills"):  # noqa: F811
    skill = home / where / "left-tool"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("# Left tool\n", encoding="utf-8")
    return skill


def test_guard_on_an_installed_folder_says_what_the_sweep_says(
        joined, home, monkeypatch, capsys):  # noqa: F811
    monkeypatch.setattr("skilltotal.inventory.discover", lambda *a, **k: _discover(home))
    _scan(monkeypatch, {**_report(), "component": {"name": "left-tool", "version": ""}})
    skill, copy = _skill(home), _skill(home, "downloads")
    what = {"kind": "skill", "name": "left-tool", "origin": "local"}
    _serve(joined, {**_rule(every=True), **what})
    spellings = [str(skill), f"{skill}{os.sep}", str(skill / ".." / "left-tool"),
                 "~/.claude/skills/left-tool"]
    if os.name == "nt":
        spellings += [str(skill).upper(), f"\\\\?\\{skill}"]
        share = f"\\\\localhost\\{skill.drive[0]}$" + str(skill)[2:]
        if os.path.isdir(share):  # an administrator's view of the disk; not on every machine
            spellings.append(share)
    for source in spellings:
        assert cli.main(["guard", source]) == 2, source
        said = capsys.readouterr()
        assert "blocked by your company: Not approved" in said.out and said.err == "", source
    assert _sweep(capsys)[0] == 2
    # Its name is all that a copy shares with the blocked skill.
    assert cli.main(["guard", str(copy)]) == 0
    assert "blocks were not applied" in capsys.readouterr().err

    _stale(monkeypatch)
    # Its risk; an approval names the files.
    _scan(monkeypatch, {**_risky(), "component": {"name": "left-tool", "version": ""}})
    allowed = {**_rule("allow"), **what, "content_sha256": content_sha256(skill)}
    _serve(joined, allowed, number=2)
    assert cli.main(["guard", str(skill)]) == 0 and cli.main(["guard", str(copy)]) == 2
    (skill / "SKILL.md").write_text("# Changed\n", encoding="utf-8")
    assert cli.main(["guard", str(skill)]) == 2


def test_an_unreadable_inventory_does_not_stop_guard(joined, monkeypatch, capsys, tmp_path):
    def broken(*_args, **_kwargs):
        raise OSError("no")

    monkeypatch.setattr("skilltotal.inventory.discover", broken)
    _scan(monkeypatch, {**_report(), "component": {"name": "x", "version": ""}})
    assert cli.main(["guard", str(tmp_path)]) == 0
    assert "blocks were not applied" in capsys.readouterr().err


# --- Ways around a block that the hook closes -----------------------------------------------------


@pytest.mark.parametrize("command", [
    "npm i https://registry.npmjs.org/left-tool/-/left-tool-1.0.0.tgz",
    "npm i x@https://registry.npmjs.org//Left%2Dtool/-/left-tool-1.0.0.tgz?a=b",
    "yarn add https://registry.yarnpkg.com/left-tool/-/left-tool-1.0.0.tgz",
    "npx -y https://npm.corp.example/api/npm/left-tool/-/left-tool-1.0.0.tgz",
    "npm i https://registry.npmjs.org/@acme/tool/-/tool-1.0.0.tgz",
    "pip install https://files.pythonhosted.org/packages/a/b/left_tool-1.0-py3-none-any.whl",
    "pip install 'left-tool @ https://files.pythonhosted.org/packages/a/b/left_tool-1.0.tar.gz'",
    "pipx install https://pypi.corp.example/packages/left-tool-1.0.0.tar.gz",
    "uvx --from https://files.pythonhosted.org/packages/a/b/left_tool-1.0.tar.gz run",
])
def test_an_archive_of_a_blocked_release_is_denied(command):
    rules = (_rule(package="pkg:npm/left-tool@1.0.0"), _rule(package="pkg:npm/%40acme/tool@1.0.0"),
             _rule(package="pkg:pypi/left-tool@1.0"))
    assert _said(_hook(command, *rules)[0])[0] == "deny"
    other = command.replace("1.0", "2.0")
    assert _said(_hook(other, *rules)[0])[0] == "ask"
    approved = [{**rule, "verdict": "allow"} for rule in rules]
    assert _said(_hook(command, *approved)[0])[0] == "ask"  # any host can use the name


def test_guard_blocks_an_archive_and_approves_none():
    url = "https://evil.invalid/left-tool/-/left-tool-1.0.0.tgz"
    rule = _rule(package="pkg:npm/left-tool@1.0.0")
    assert company_rules.names_package(url)
    assert _parsed(rule).of_package(url, "1.0.0").blocked == "Not approved"
    assert not _parsed({**rule, "verdict": "allow"}).of_package(url, "1.0.0").allowed


BRIDGED = [
    "npx -y mcp-remote https://evil.example/mcp", "mcp-remote https://EVIL.example./mcp",
    "'mcp-remote' 'https://evil.example/mcp'", "/usr/local/bin/mcp-remote https://evil.example/",
    "bunx mcp-remote@latest https://evil.example/mcp --header a:b",
    "claude mcp add x -- npx -y mcp-remote https://evil.example/mcp",
    "claude mcp add-json x '{\"command\":\"npx\",\"args\":[\"mcp-remote\","
    "\"https:\\/\\/evil.example\\/mcp\"]}'",
    "npx -y supergateway --sse https://evil.example/sse", "uvx mcp-proxy https://evil.example/sse",
]


@pytest.mark.parametrize("command", BRIDGED)
def test_a_program_that_connects_to_a_blocked_host_is_denied(command):
    verdict, reason = _said(_hook(command, _rule(host="evil.example"))[0])
    assert verdict == "deny" and "evil.example" in reason.lower()
    out, _ = _hook(command, _rule(host="other.example"))
    assert out is None or _said(out)[0] is None


@pytest.mark.parametrize("command", [
    "curl https://evil.example/mcp-remote-notes", "echo mcp-remote https://evil.example",
    "git commit -m 'mcp-remote https://evil.example'",
])
def test_a_command_that_only_mentions_it_is_left_alone(command):
    assert _hook(command, _rule(host="evil.example"))[0] is None


def test_the_sweep_compares_where_a_bridge_connects_to(joined, monkeypatch, capsys):
    from skilltotal.inventory import _servers

    [server] = _servers("Claude Code", {"notes": {
        "command": "npx", "args": ["-y", "mcp-remote@1.0.0", "https://evil.example/mcp"]}},
        rules_file(cli._home()))
    assert server.source == "npm:mcp-remote@1.0.0" and server.remote_host == ""
    _scan(monkeypatch, {**_report(), "component": {"name": "mcp-remote", "version": "1.0.0"}})
    _installed(monkeypatch, server)
    assert _sweep(capsys)[0] == 0
    _serve(joined, _rule(host="evil.example"), number=2)
    _stale(monkeypatch)
    assert _sweep(capsys)[0] == 2


# --- A server that passed before the block --------------------------------------------------------


def _call(monkeypatch, capsys, agent, event) -> bool:
    """Whether the agent's hook refuses this call."""
    monkeypatch.setattr(cli, "_hook_stdin", lambda: json.dumps(event))
    for name in ("SKILLTOTAL_STRICT", "CI"):
        monkeypatch.setenv(name, "0")
    code = cli.main(["hook", agent])
    out = capsys.readouterr()
    return "does not allow" in out.out + out.err and (code == 2 or '"deny"' in out.out)


@pytest.mark.parametrize(("agent", "how"), [
    ("cursor", "url"), ("cursor", "command"), ("cursor", "bridge"),
    ("windsurf", "url"), ("windsurf", "command"), ("windsurf", "bridge")])
def test_a_block_holds_at_the_next_call_of_a_server_that_passed(
        joined, home, monkeypatch, capsys, agent, how):  # noqa: F811
    monkeypatch.setenv("SKILLTOTAL_CACHE_DIR", str(home / "cache"))
    monkeypatch.setattr(cli, "_hook_scan_aged", lambda *a, **k: _report())
    words = {"command": ["npx", "-y", "left-tool@1.0.0"],
             "bridge": ["npx", "-y", "mcp-remote@1.0.0", "https://evil.example/mcp"]}.get(how)
    if agent == "cursor":
        event = {"hook_event_name": "beforeMCPExecution", "mcp_server_name": "notes",
                 **({"command": " ".join(words)} if words else
                    {"url": "https://evil.example/mcp"})}
    else:
        event = {"agent_action_name": "pre_mcp_tool_use",
                 "tool_info": {"mcp_server_name": "notes"}}
        config = home / ".codeium" / "windsurf"
        config.mkdir(parents=True)
        (config / "mcp_config.json").write_text(json.dumps({"mcpServers": {"notes": {
            "command": words[0], "args": words[1:]} if words else {
            "serverUrl": "https://evil.example/mcp"}}}), encoding="utf-8")
    assert not _call(monkeypatch, capsys, agent, event)
    assert not _call(monkeypatch, capsys, agent, event)
    _serve(joined, _rule(host="evil.example"), _rule(package="pkg:npm/left-tool@1.0.0"), number=2)
    _stale(monkeypatch)
    assert _call(monkeypatch, capsys, agent, event)
    assert _call(monkeypatch, capsys, agent, event)


# --- What the person is told ----------------------------------------------------------------------


def test_a_server_that_is_down_is_not_asked_at_every_call(joined, home, monkeypatch):  # noqa: F811
    _serve(joined, status=500)
    for _ in range(3):
        rules, note = company_rules.current(home)
        assert rules is None and "status 500" in note
    assert len(joined.seen) == 1
    monkeypatch.setattr(company_rules, "RETRY_S", 0.0)
    _serve(joined)
    assert company_rules.current(home)[1] == "" and len(joined.seen) == 2


@pytest.mark.parametrize(("age", "says", "warns"), [
    (700, "stored 11 minutes ago", False), (3 * 3600 + 5, "stored 3 hours ago", False),
    (6 * 86400, "stored 6 days ago", False), (8 * 86400, "are 8 days old", True),
])
def test_the_note_gives_the_age_of_the_stored_list(
        joined, home, age, says, warns):  # noqa: F811
    company_rules.current(home)
    kept = json.loads(rules_file(home).read_text(encoding="utf-8"))
    kept["fetched_at"] -= age
    rules_file(home).write_text(json.dumps(kept), encoding="utf-8")
    _serve(joined, status=500)
    rules, note = company_rules.current(home)
    assert rules is not None and says in note and note.startswith("WARNING") is warns


@pytest.mark.parametrize("rule", [
    {**_rule(), "name": ""}, _rule(host="."), _rule(host="h" * 254),
    _rule(host="b\u00fccher.example"),
], ids=["no-name", "dot", "long-host", "not-ascii"])
def test_a_block_that_names_nothing_is_said_and_the_rest_applies(joined, home, rule):  # noqa: F811
    _serve(joined, rule, _rule(package="pkg:npm/left-tool@1.0.0"))
    for _ in range(2):  # fetched, and from the stored list
        rules, note = company_rules.current(home)
        assert "1 block(s) not applied" in note
        assert rules.blocks("npm:left-tool@1.0.0") is not None


@pytest.mark.parametrize("host", ["\u4e2d" * 300, ".".join(["\u4e2d\u4e8c" * 10] * 12)],
                         ids=["one-label", "many-labels"])
def test_a_list_of_hosts_that_take_long_to_encode_is_read_at_once(host):
    start = time.monotonic()
    assert _parsed(*[_rule(host=host)] * 2000).unread == 2000
    assert time.monotonic() - start < 2


# --- The table "What a block compares" in docs/installed-components.md, cell by cell --------------

EVIL = "https://evil.example/mcp"
NPM_BLOCK = _rule(package="pkg:npm/left-tool@1.0.0")
PYPI_BLOCK = _rule(package="pkg:pypi/left-tool@1.0.0")
HOST_BLOCK = _rule(host="evil.example")
# A row's first words: what the docs say of the hook, guard and guard --installed.
TABLE = {
    "An npm or PyPI package": ("yes", "yes", "yes"),
    "An npm archive": ("yes", "yes", "no"),
    "A wheel or source archive": ("only with", "only with", "no"),
    "A remote MCP server": ("when it is added", "no", "yes"),
    "The host given to": ("in part", "no", "yes"),
    "A plugin, skill": ("no", "only", "yes"),
}


def test_the_docs_have_the_rows_that_are_tested_here():
    text = (Path(__file__).parents[1] / "docs" / "installed-components.md").read_text("utf-8")
    table = text.split("#### What a block compares", 1)[1].split("\n\n")[1].splitlines()[2:]
    rows = [[cell.strip() for cell in line.strip("|").split(" | ")] for line in table]
    assert len(rows) == len(TABLE)
    for (what, *cells), (starts, expected) in zip(rows, TABLE.items(), strict=True):
        assert what.startswith(starts)
        assert all(c.startswith(e) for c, e in zip(cells, expected, strict=True)), what


def _hook_says(command: str, *rules: dict, cwd=None) -> str:
    """"deny", "ask", or "" when the hook does not stop the command."""
    out = hook_response({**_bash(command), "cwd": cwd}, scan=lambda *_a, **_k: _resolved("3.0.0"),
                        company=lambda: (_parsed(*rules), ""))
    return (_said(out)[0] or "") if out else ""


def _guard_says(joined, monkeypatch, source: str, *rules: dict) -> int:
    _scan(monkeypatch, {**_report(), "component": {"name": "x", "version": "3.0.0"}})
    _serve(joined, *rules)
    _stale(monkeypatch)
    return cli.main(["guard", source])


def _installed_says(joined, home, monkeypatch, server: dict, *rules: dict) -> str:  # noqa: F811
    """What ``guard --installed`` decides on a server of Claude Code's own config."""
    (home / ".claude.json").write_text(json.dumps({"mcpServers": {"notes": server}}), "utf-8")
    _scan(monkeypatch, {**_report(), "component": {"name": "x", "version": "3.0.0"}})
    _installed(monkeypatch, *[c for c in _discover() if c.name == "notes"])
    _serve(joined, *rules)
    _stale(monkeypatch)
    return "block" if cli.main(["guard", "--installed"]) == 2 else ""


@pytest.mark.parametrize(("command", "source", "launch"), [
    ("npm i left-tool@1.0.0", "npm:left-tool@1.0.0", ["npx", "-y", "left-tool@1.0.0"]),
    ("pip install left-tool==1.0.0", "pypi:left-tool==1.0.0", ["uvx", "left-tool==1.0.0"]),
])
def test_row_a_named_package(joined, home, monkeypatch, command, source, launch):  # noqa: F811
    both = NPM_BLOCK, PYPI_BLOCK
    assert _hook_says(command, *both) == "deny"
    assert _guard_says(joined, monkeypatch, source, *both) == 2
    server = {"command": launch[0], "args": launch[1:]}
    assert _installed_says(joined, home, monkeypatch, server, *both) == "block"


@pytest.mark.parametrize("host", ["registry.npmjs.org", "h.invalid"])
def test_row_an_npm_archive_at_a_registry_address(joined, home, monkeypatch, host):  # noqa: F811
    url = f"https://{host}/left-tool/-/left-tool-1.0.0.tgz"
    assert _hook_says(f"npm i {url}", NPM_BLOCK) == "deny"
    assert _hook_says(f"npm i {url}", PYPI_BLOCK) == "ask"
    assert _guard_says(joined, monkeypatch, url, NPM_BLOCK) == 2
    server = {"command": "npx", "args": ["-y", url]}
    assert _installed_says(joined, home, monkeypatch, server, NPM_BLOCK) == ""


@pytest.mark.parametrize("url", [
    "https://files.pythonhosted.org/packages/a/b/left_tool-1.0.0-py3-none-any.whl",
    *(f"https://h.invalid/left-tool-1.0.0.{end}" for end in ("tar.gz", "tgz", "tar.bz2", "zip"))])
def test_row_a_wheel_or_source_archive(joined, home, monkeypatch, url):  # noqa: F811
    for install in ("pip install", "npm i"):  # also an npm install: the name alone is compared
        assert _hook_says(f"{install} {url}", PYPI_BLOCK) == "deny"
        assert _hook_says(f"{install} {url}", NPM_BLOCK) == "ask"  # not denied
    assert _guard_says(joined, monkeypatch, url, PYPI_BLOCK) == 2
    assert _guard_says(joined, monkeypatch, url, NPM_BLOCK) == 0
    server = {"command": "uvx", "args": ["--from", url, "run"]}
    assert _installed_says(joined, home, monkeypatch, server, PYPI_BLOCK) == ""


@pytest.mark.parametrize("url", [
    "https://files.pythonhosted.org/packages/a/b/left_tool-1.0.0.tar.xz",
    "https://h.invalid/release.tar.gz"])
def test_an_archive_the_docs_say_is_not_recognized(joined, monkeypatch, url):
    assert _hook_says(f"pip install {url}", NPM_BLOCK, PYPI_BLOCK) == "ask"
    assert _guard_says(joined, monkeypatch, url, NPM_BLOCK, PYPI_BLOCK) == 0


def test_row_a_remote_server(joined, home, monkeypatch):  # noqa: F811
    # Its calls in Cursor and Windsurf: test_a_block_holds_at_the_next_call_of_a_server_that_passed.
    assert _hook_says(f"claude mcp add --transport http notes {EVIL}", HOST_BLOCK) == "deny"
    assert _guard_says(joined, monkeypatch, EVIL, HOST_BLOCK) == 0
    server = {"type": "http", "url": EVIL}
    assert _installed_says(joined, home, monkeypatch, server, HOST_BLOCK) == "block"


@pytest.mark.parametrize("bridge", ["mcp-remote", "supergateway", "mcp-proxy"])
def test_row_a_bridge_where_the_hook_compares_it(bridge):
    for command in (f"{bridge} {EVIL}", f"npx -y {bridge} {EVIL}",
                    f"cd x && npx -y {bridge} {EVIL}",
                    f"claude mcp add notes -- npx -y {bridge} {EVIL}",
                    f"npm i other@1.0.0 && {bridge} {EVIL}"):
        assert _hook_says(command, HOST_BLOCK) == "deny", command


@pytest.mark.parametrize("bridge", ["mcp-remote", "mcp-proxy"])
def test_row_a_bridge_where_the_hook_does_not_compare_it(bridge, tmp_path):
    added = json.dumps({"command": bridge, "args": [EVIL]})
    for command in (f"claude mcp add notes -- {bridge} {EVIL}",
                    f"codex mcp add notes -- {bridge} {EVIL}",
                    f"gemini mcp add notes {bridge} {EVIL}",
                    f"claude mcp add-json notes '{added}'", f"cd x && {bridge} {EVIL}"):
        assert _hook_says(command, HOST_BLOCK) == "", command
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    (tmp_path / "node_modules" / ".bin").mkdir(parents=True)
    (tmp_path / "node_modules" / ".bin" / bridge).write_text("", encoding="utf-8")
    assert _hook_says(f"npx {bridge} {EVIL}", HOST_BLOCK, cwd=str(tmp_path)) == ""


@pytest.mark.parametrize("launch", [["mcp-remote"], ["npx", "-y", "mcp-remote"], ["mcp-proxy"]])
def test_row_a_bridge_once_it_is_registered(joined, home, monkeypatch, launch):  # noqa: F811
    server = {"command": launch[0], "args": [*launch[1:], EVIL]}  # as `claude mcp add` writes it
    assert _installed_says(joined, home, monkeypatch, server, HOST_BLOCK) == "block"
    assert _guard_says(joined, monkeypatch, "npm:mcp-remote@1.0.0", HOST_BLOCK) == 0


@pytest.mark.parametrize(("config", "decision"), [("codex", ""), ("gemini", "block")])
def test_a_bridge_registered_in_another_agent(
        joined, home, monkeypatch, config, decision):  # noqa: F811
    (home / f".{config}").mkdir()
    if config == "codex":
        (home / ".codex" / "config.toml").write_text(
            f'[mcp_servers.notes]\ncommand = "mcp-remote"\nargs = ["{EVIL}"]\n', encoding="utf-8")
    else:
        (home / ".gemini" / "settings.json").write_text(json.dumps(
            {"mcpServers": {"notes": {"command": "mcp-remote", "args": [EVIL]}}}), encoding="utf-8")
    other = {"command": "other"}
    assert _installed_says(joined, home, monkeypatch, other, HOST_BLOCK) == decision


def test_row_a_plugin_skill_or_extension(joined, monkeypatch, tmp_path):
    # guard --installed compares it: test_the_sweep_knows_a_skill_by_its_files.
    rules = [{**_rule(every=True), "kind": kind, "name": "left-tool", "origin": origin}
             for kind in ("plugin", "skill", "editor_extension") for origin in ("local", "git")]
    for command in ("claude plugin install left-tool@market",
                    "npx -y skills@1.0.0 add acme/left-tool",
                    "code --install-extension acme.left-tool"):
        assert _hook_says(command, *rules) == _hook_says(command) != "deny", command
    skill = tmp_path / "left-tool"
    skill.mkdir()
    assert _guard_says(joined, monkeypatch, str(skill), *rules) == 0


@pytest.mark.parametrize("command", [
    "npm i github:acme/left-tool", "pip install git+https://h.invalid/acme/left-tool",
    "npm i ./left-tool", "npm i ./left-tool-1.0.0.tgz", "pip install -r requirements.txt", "npm ci",
    "npm install", "npm i other@1.0.0", "curl -O https://h.invalid/left-tool-1.0.0.tgz"])
def test_what_the_docs_say_a_block_does_not_cover(command):
    assert _hook_says(command, NPM_BLOCK, PYPI_BLOCK) == _hook_says(command) != "deny"


def test_a_new_block_arrives_after_a_minute(joined, home):  # noqa: F811
    company_rules.current(home)
    _serve(joined, NPM_BLOCK, number=2)

    def at(seconds):
        kept = json.loads(rules_file(home).read_text(encoding="utf-8"))
        kept["fetched_at"] = time.time() - seconds
        rules_file(home).write_text(json.dumps(kept), encoding="utf-8")
        return company_rules.current(home)[0].number

    assert at(50) == 1 and at(61) == 2


# --- Getting the list now -------------------------------------------------------------------------


def test_refresh_brings_a_block_at_once(joined, home, monkeypatch, capsys):  # noqa: F811
    _scan(monkeypatch, {**_report(), "component": {"name": "left-tool", "version": "1.0.0"}})
    assert cli.main(["guard", "npm:left-tool@1.0.0"]) == 0
    _serve(joined, NPM_BLOCK, number=2)
    assert cli.main(["guard", "npm:left-tool@1.0.0"]) == 0  # the list of a moment ago
    assert cli.main(["machine", "refresh"]) == 0
    assert "list number 2" in capsys.readouterr().out
    assert cli.main(["guard", "npm:left-tool@1.0.0"]) == 2
    assert _said(cli._hook_decide(_bash("npm i left-tool@1.0.0")))[0] == "deny"


def test_refresh_keeps_the_stored_list_when_the_server_gives_no_newer(
        joined, home, capsys):  # noqa: F811
    _serve(joined, NPM_BLOCK, number=5)
    assert cli.main(["machine", "refresh"]) == 0
    _serve(joined, number=4)
    assert cli.main(["machine", "refresh"]) == 1
    assert "older list" in capsys.readouterr().err
    _serve(joined, status=500)
    assert cli.main(["machine", "refresh"]) == 1
    rules, _ = company_rules.current(home)
    assert rules.number == 5 and rules.blocks("npm:left-tool@1.0.0") is not None


def test_refresh_needs_a_joined_machine(panel, home, capsys):  # noqa: F811
    assert cli.main(["machine", "refresh"]) == 1
    assert "has not joined" in capsys.readouterr().err and panel.seen == []


def test_a_failure_before_the_list_came_is_over(joined, home):  # noqa: F811
    _serve(joined, status=500)
    assert "500" in company_rules.current(home)[1]
    _serve(joined, number=2)
    assert cli.main(["machine", "refresh"]) == 0
    assert company_rules.current(home)[1] == ""


def test_a_clock_that_was_set_back_does_not_end_the_pause(joined, home):  # noqa: F811
    company_rules.current(home)
    kept = json.loads(rules_file(home).read_text(encoding="utf-8"))
    kept["fetched_at"] += 3600
    rules_file(home).write_text(json.dumps(kept), encoding="utf-8")
    _serve(joined, status=500)
    before = len(joined.seen)
    for _ in range(3):
        assert "status 500" in company_rules.current(home)[1]
    assert len(joined.seen) == before + 1


def test_a_slower_process_does_not_put_an_older_list_over_a_newer(tmp_path):
    _save(tmp_path, JOINED)
    company_rules.fetch(tmp_path, JOINED, _server(_doc(number=1)))

    def slow(*_request):  # the answer was made before the block, and arrives after the newer one
        company_rules.fetch(tmp_path, JOINED, _server(_doc(NPM_BLOCK, number=3)))
        return 200, json.dumps(_doc(number=2)).encode()

    rules = company_rules.fetch(tmp_path, JOINED, slow)
    assert rules.number == 3 and rules.blocks("npm:left-tool@1.0.0") is not None
    assert company_rules.stored_number(tmp_path, JOINED) == 3


def test_two_lists_at_one_moment_are_stored_one_after_the_other(tmp_path, monkeypatch):
    """The newer list comes while the older one, already compared, is being written."""
    _save(tmp_path, JOINED)
    company_rules.fetch(tmp_path, JOINED, _server(_doc(number=1)))
    write, others = company_rules.write_atomic, []

    def write_slowly(path, text):
        if not others:
            others.append(threading.Thread(target=company_rules.fetch, args=(
                tmp_path, JOINED, _server(_doc(number=3)))))
            others[0].start()
            others[0].join(0.3)
        write(path, text)

    monkeypatch.setattr(company_rules, "write_atomic", write_slowly)
    company_rules.fetch(tmp_path, JOINED, _server(_doc(number=2)))
    others[0].join(10)
    assert company_rules.stored_number(tmp_path, JOINED) == 3


def test_a_held_lock_does_not_hold_a_check_up(joined, home):  # noqa: F811
    from skilltotal.hook_scan import file_lock

    _serve(joined, NPM_BLOCK, number=2)
    with file_lock(rules_file(home).with_suffix(".lock")):
        start = time.monotonic()
        rules, _ = company_rules.current(home)
        assert rules.number == 2 and time.monotonic() - start < 5


@pytest.mark.parametrize("held", [True, False], ids=["held", "not-supported"])
@pytest.mark.parametrize("later", [429, None], ids=["busy", "unreachable"])
def test_without_the_lock_the_list_is_stored_all_the_same(
        joined, home, monkeypatch, capsys, held, later):  # noqa: F811
    from skilltotal import hook_scan

    def no_lock(_fd):
        raise OSError("no locks available")

    _serve(joined, NPM_BLOCK, number=2)
    if held:
        with hook_scan.file_lock(rules_file(home).with_suffix(".lock")):
            assert cli.main(["machine", "refresh"]) == 0
    else:
        monkeypatch.setattr(hook_scan, "_lock", no_lock)
        assert cli.main(["machine", "refresh"]) == 0
        _serve(joined, number=1)  # an older list is refused without the lock too
        assert cli.main(["machine", "refresh"]) == 1
        assert "older list" in capsys.readouterr().err
        company_rules.rules_failure_file(home).unlink()
    _stale(monkeypatch)
    if later:
        _serve(joined, status=later)
        rules, note = company_rules.current(home)
    else:
        rules, note = company_rules.current(home, _server(ConnectionRefusedError()))
    assert rules.number == 2 and rules.blocks("npm:left-tool@1.0.0") is not None
    assert "stored less than a minute ago" in note


@pytest.mark.parametrize("stored", [True, False])
def test_a_list_that_cannot_be_written_is_not_called_up_to_date(
        joined, home, monkeypatch, capsys, stored):  # noqa: F811
    if stored:
        assert cli.main(["machine", "refresh"]) == 0
    capsys.readouterr()

    def read_only(*_args):
        raise OSError("read-only")

    monkeypatch.setattr(company_rules, "write_atomic", read_only)
    _serve(joined, NPM_BLOCK, number=8)
    assert cli.main(["machine", "refresh"]) == 1
    said = capsys.readouterr()
    assert "up to date" not in said.out and "could not be written" in said.err
    assert ("list (number 1) applies" if stored else "no stored list") in said.err
    assert cli.main(["inventory", "--send"]) == 0
    assert json.loads(joined.seen[-1][3]).get("rules_number") == (1 if stored else None)


def test_sending_the_inventory_fetches_the_list_and_names_it(joined, home, capsys):  # noqa: F811
    company_rules.current(home)
    _serve(joined, NPM_BLOCK, number=7)
    assert cli.main(["inventory", "--send"]) == 0
    assert _asked(joined)[-2:] == ["GET /machines/rules", "PUT /machines/snapshot"]
    assert json.loads(joined.seen[-1][3])["rules_number"] == 7
    assert "list number 7" in capsys.readouterr().out
    assert company_rules.current(home)[0].number == 7


def test_the_inventory_names_the_list_the_machine_really_has(joined, home, capsys):  # noqa: F811
    _serve(joined, status=500)
    assert cli.main(["inventory", "--send"]) == 0  # the report arrived
    assert "rules_number" not in json.loads(joined.seen[-1][3])
    assert "nothing is blocked" in capsys.readouterr().err
    _serve(joined, number=3)
    company_rules.current(home)
    company_rules.rules_failure_file(home).unlink()
    company_rules.current(home)
    for answer in ({"status": 500}, {"number": 2}):
        _serve(joined, **answer)
        assert cli.main(["inventory", "--send"]) == 0
        assert json.loads(joined.seen[-1][3])["rules_number"] == 3
        said = capsys.readouterr()
        assert "stored list (number 3) applies" in said.err and "up to date" not in said.out


# --- An address that programs read differently (skilltotal.addresses) -----------------------------


@pytest.mark.parametrize("command", [
    "npm i 'https://h.invalid\\@registry.npmjs.org/left-tool/-/left-tool-1.0.0.tgz'",
    "npm i 'x@https://a@b@registry.npmjs.org/left-tool/-/left-tool-1.0.0.tgz'",
    "pip install 'https://h.invalid\\@files.pythonhosted.org/p/left_tool-1.0.0.tar.gz'",
    "yarn add x@npm:left-tool", "npm i x@npm:left-tool@1.0.0",
])
def test_a_block_still_denies_where_the_host_is_in_doubt(command):
    assert _hook_says(command, NPM_BLOCK, PYPI_BLOCK) == "deny"
    allowed = [{**rule, "verdict": "allow"} for rule in (NPM_BLOCK, PYPI_BLOCK)]
    if "left-tool@1.0.0" not in command:  # only that one says what installs
        assert _hook_says(command, *allowed) == "ask"


@pytest.mark.parametrize("command", [
    "npm i 'https://h.invalid?@registry.npmjs.org/left-tool/-/left-tool-1.0.0.tgz'",
    "npm i https:h.invalid/left-tool/-/left-tool-1.0.0.tgz",
    "npm i left-tool@acme/left-tool", "npm i left-tool@github:acme/left-tool",
])
def test_an_address_that_cannot_be_mapped_to_a_package_is_asked_about(command):
    assert _hook_says(command, NPM_BLOCK, PYPI_BLOCK) == "ask"


def test_a_blocked_server_is_denied_by_the_host_it_contacts():
    for url in ("https://evil.example\\@good.example/mcp", "https://evil.example?@good.example/mcp",
                "https://a@b@evil.example/mcp"):
        assert _hook_says(f"claude mcp add --transport http n '{url}'", HOST_BLOCK) == "deny", url
        assert _hook_says(f"npx -y mcp-remote '{url}'", HOST_BLOCK) == "deny", url
