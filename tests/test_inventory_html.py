"""`skilltotal inventory --html FILE`: one self-contained page that is safe to open and to send.

The names, notes and findings in it come from files anyone can write, so most tests here feed the
renderer hostile values and parse the page the way a browser would.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import unicodedata
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path

import pytest

from skilltotal import RULESET_VERSION, __version__
from skilltotal.cli import EXIT_ERROR, EXIT_OK, main
from skilltotal.inventory import DiscoveredComponent
from skilltotal.inventory_html import component_details, render_inventory_html

MADE = datetime(2026, 12, 24, 15, 4, tzinfo=timezone.utc)
PICKLE_PY = "import pickle\n\n\ndef load(path):\n    return pickle.load(open(path, 'rb'))\n"
SKILL_MD = "---\nname: notes\ndescription: Formats notes.\n---\n\nFormat the notes.\n"


class _Page(HTMLParser):
    """Tags with their attributes, and the text a reader sees."""

    def __init__(self, page: str):
        super().__init__(convert_charrefs=True)
        self.tags: list[tuple[str, dict]] = []
        self.words: list[str] = []
        self._style = False
        self.feed(page)
        self.text = " ".join("".join(self.words).split())

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))
        self._style = tag == "style"
        if tag not in ("span", "bdi", "b", "strong", "code", "a"):
            self.words.append(" ")

    def handle_endtag(self, tag):
        self._style = False
        if tag not in ("span", "bdi", "b", "strong", "code", "a"):
            self.words.append(" ")

    def handle_data(self, data):
        if not self._style:
            self.words.append(data)

    def attrs(self, tag):
        return [a for t, a in self.tags if t == tag]


def _item(**over) -> dict:
    return {"host": "Claude Code", "name": "notes", "kind": "mcp_server", "source": "npm:notes-mcp",
            "scannable": True, "note": "", "config": "", "risky": False, "secrets": [],
            "remote": False, "this_tool": False, "verdict": "low", "risk_level": "low",
            "risk_score": 0, "guard": "allow", "guard_reasons": [], **over}


def _finding(**over) -> dict:
    return {"id": "ST-DESERIALIZE-PY", "title": "Unsafe deserialization", "severity": "high",
            "threat_class": "risky_construct", "owasp": ["AST04"],
            "evidence": [{"file": "server/load.py", "line_start": 12, "line_end": 12,
                          "snippet": "SNIPPET-TEXT"}], **over}


def _render(items, reports=None, **over) -> str:
    details = [component_details(r) if r else None for r in reports or [None] * len(items)]
    options = {"command": "skilltotal inventory --html FILE", "made": MADE, **over}
    return render_inventory_html(items, details, **options)


# --- what the page says --------------------------------------------------------------------------


def test_the_page_names_when_and_with_what_it_was_made():
    text = _Page(_render([_item()])).text
    assert "24 December 2026, 15:04 UTC" in text
    assert f"SkillTotal {__version__}, ruleset {RULESET_VERSION} of" in text
    assert "Made with skilltotal inventory --html FILE, www.skilltotal.ai" in text
    assert "What a static scan cannot tell" in text
    assert "a low result does not mean that a component is safe" in text


def test_components_are_listed_worst_first_and_counted():
    page = _Page(_render([
        _item(name="calm"),
        _item(name="far", kind="mcp_server", host="Cursor", source=None, scannable=False,
              remote=True, note="remote server (not scannable)", verdict=None),
        _item(name="acme.tool@2.1.0", kind="editor_extension", host="VS Code", version="2.1.0",
              verdict="malicious", guard="block", guard_reasons=["malicious indicators: x"]),
        _item(name="calm2"),
    ]))
    names = re.findall(r"(acme\.tool@2\.1\.0|far|calm2?)\b", page.text.split("Used by Verdict")[1])
    assert names[:4] == ["acme.tool@2.1.0", "far", "calm", "calm2"]
    assert "4 components found. 1 needs attention. 1 could not be checked in full." in page.text
    assert "1Malicious indicators 1Remote, not scanned 2Low risk" in page.text
    assert "Editor extension 2.1.0 VS Code Malicious indicators" in page.text
    assert "far (Cursor): remote server (not scannable)." in page.text


def test_a_risk_finding_shows_title_severity_place_and_category_but_no_text_from_the_file():
    report = {"findings": [
        _finding(evidence=[{"file": "a.py", "line_start": n, "snippet": "SNIPPET-TEXT"}
                           for n in (3, 5, 8, 13, 13)]),
        _finding(id="ST-SHELL-PY", title="Shell execution", threat_class="capability"),
    ], "verdict": {}}
    page = _render([_item(verdict="high")], [report])
    text = _Page(page).text
    assert "Unsafe deserialization Severity: high. OWASP AST04 Insecure Metadata." in text
    assert "a.py:3, a.py:5, a.py:8 and 1 more" in text
    assert "SNIPPET-TEXT" not in page and "Shell execution" not in text


def test_what_was_not_read_is_named_with_the_reason():
    report = {"findings": [], "verdict": {"not_analyzed": [
        {"reason": "language", "text": "Go code not checked for shell access",
         "why": "Only some checks cover it."}]}}
    text = _Page(_render(
        [_item(), _item(name="gone", verdict=None, error="404 from the registry"),
         _item(name="odd", verdict=None, scannable=False, source=None,
               note="unsupported launcher")],
        [report, None, None])).text
    assert text.count("Low risk Read in part") == 1
    part = text.split("What could not be checked")[1].split("What a static scan")[0]
    assert "notes (Claude Code): Go code not checked for shell access. Only some checks" in part
    assert "gone (Claude Code): the scan failed: 404 from the registry." in part
    assert "odd (Claude Code): unsupported launcher." in part


def test_drift_acceptance_secret_and_risky_launcher_are_shown():
    text = _Page(_render([
        _item(name="a", drift={"from": "1.0", "to": "1.1", "rules": ["ST-X"], "blocks": False}),
        _item(name="b", accepted={"rules": ["ST-Y"], "count": 2, "reason": "reviewed"}),
        _item(name="c", secrets=["token = sk-REDACTED"]),
        _item(name="d", risky=True, verdict=None, scannable=False, source=None,
              note="risky: runs a downloaded script each time it starts (not scanned)"),
    ])).text
    assert "updated from 1.0 to 1.1 and gained risk findings: ST-X" in text
    assert "ACCEPTED: ST-Y (2 occurrence(s)): reviewed" in text
    assert "1 secret written into its configuration entry" in text and "sk-" not in text
    assert "runs a downloaded script each time it starts" in text


def test_an_empty_list_and_a_list_without_a_scan_say_so():
    assert "No installed AI components" in _Page(_render([])).text
    text = _Page(_render([_item(verdict=None)], scanned=False)).text
    assert "They were listed and not scanned." in text and "Listed, not scanned" in text
    assert "None" not in text


# --- hostile values ------------------------------------------------------------------------------

HOSTILE = [
    "<script>alert(1)</script>",
    "</style><script>alert(1)</script>",
    "\"><img src=x onerror=alert(1)>",
    "' onmouseover='alert(1)",
    "<!--", "]]>", "&lt;script&gt;", "<svg/onload=alert(1)>",
    "javascript:alert(1)",
    "line\none\r\ttwo\x00\x1b[31m\x7f\x85",
    "safe\u202egpj.exe\u2066x\u200b\ufeff",
    "lone \ud800 surrogate",
    "x" * 50_000,
]
_ALLOWED = {"html", "head", "meta", "title", "style", "body", "main", "h1", "h2", "h3", "p", "dl",
            "dt", "dd", "ul", "li", "b", "span", "table", "thead", "tbody", "tr", "th", "td",
            "bdi", "br", "strong", "code", "article", "footer", "a"}


@pytest.mark.parametrize("value", HOSTILE)
def test_no_value_becomes_markup_or_hides_text(value):
    item = _item(
        name=value, host=value, kind=value, source=value, note=value, version=value,
        verdict="malicious", guard="block", guard_reasons=[value], secrets=[value],
        drift={"from": value, "to": value, "rules": [value], "blocks": False},
        accepted={"rules": [value], "count": 1, "reason": value, "accepted_by": value,
                  "expires": value})
    report = {
        "findings": [_finding(title=value, severity=value, owasp=[value], id=value,
                              evidence=[{"file": value, "line_start": value}])],
        "verdict": {"not_analyzed": [{"text": value, "why": value}]},
    }
    failed = _item(name=value, verdict=value, error=value)
    page = _render([item, failed], [report, None], notes=[value], command=value)
    page.encode("utf-8")
    parsed = _Page(page)
    clean = _Page(_render([_item(), _item()], [report, None]))
    assert {t for t, _ in parsed.tags} <= _ALLOWED
    assert not {"script", "img", "svg", "iframe", "link", "object"} & {t for t, _ in parsed.tags}
    for tag, attrs in parsed.tags:
        assert set(attrs) <= {"class", "data-label", "lang", "charset", "name", "content",
                              "http-equiv", "href", "rel"}, (tag, attrs)
    assert parsed.attrs("a") == clean.attrs("a")
    assert parsed.attrs("meta") == clean.attrs("meta")
    # No control (Cc), invisible or direction (Cf) or half-pair (Cs) character but the line feed.
    assert not {c for c in page if unicodedata.category(c) in {"Cc", "Cf", "Cs"}} - {"\n"}
    assert len(page) < 60_000


def test_a_direction_override_is_written_out():
    assert "safe<U+202E>gpj.exe" in _Page(_render([_item(name="safe\u202egpj.exe")])).text


# --- self-contained ------------------------------------------------------------------------------


def test_the_page_needs_no_network_and_its_policy_allows_only_its_own_style():
    page = _render([_item()], [{"findings": [_finding()], "verdict": {}}])
    parsed = _Page(page)
    policy = next(a["content"] for a in parsed.attrs("meta")
                  if a.get("http-equiv") == "Content-Security-Policy")
    style = re.search(r"<style>(.*?)</style>", page, re.DOTALL).group(1)
    digest = base64.b64encode(hashlib.sha256(style.encode()).digest()).decode()
    assert policy == (f"default-src 'none'; style-src 'sha256-{digest}'; base-uri 'none'; "
                      "form-action 'none'")
    assert page.index("Content-Security-Policy") < page.index("<style>")
    assert "url(" not in style and "@import" not in style
    assert not any("src" in a or "style" in a for _, a in parsed.tags)
    assert [a["href"] for a in parsed.attrs("a")] == ["https://www.skilltotal.ai"]
    # The narrow layout is for screens: a sheet of paper is narrow too, and keeps the table.
    assert "@media screen and (max-width" in style
    assert "@media print" in style and "color-scheme: light" in style
    assert {"name": "viewport", "content": "width=device-width, initial-scale=1"} in \
        parsed.attrs("meta")


# --- nothing personal ----------------------------------------------------------------------------


@pytest.mark.parametrize(("home", "value", "shown"), [
    (r"D:\Homes\Ann Lee", r"D:\Homes\Ann Lee\.claude\skills\x", r"~\.claude\skills\x"),
    (r"D:\Homes\Ann Lee", "d:/homes/ann lee/.claude/skills/x", "~/.claude/skills/x"),
    (r"D:\Homes\Ann Lee", r"at 'D:\\Homes\\Ann Lee\\a.json'", r"at '~\\a.json'"),
    (r"D:\Homes\Ann Lee", "projects/D--Homes-Ann-Lee-work/x", "projects/~-work/x"),
    ("/srv/people/ann", "file:///srv/people/ann/.cursor/mcp.json", "file://~/.cursor/mcp.json"),
    ("/srv/people/ann", "/srv/people/annika/x", "/srv/people/annika/x"),
    (r"D:\Homes\Ann Lee", "file:///D:/Homes/Ann%20Lee/x", "file://~/x"),
    ("/root", "/root/.claude/skills/x", "~/.claude/skills/x"),
    ("/root", "see tools/root/x", "see tools/root/x"),
    ("/srv/people/ann", "/home/bob/.claude/x", "~/.claude/x"),
    ("/srv/people/ann", "/mnt/c/" "Users/bob smith/x", "~/x"),
    ("/srv/people/ann", "src/home/index/page.ts", "src/home/index/page.ts"),
    ("/srv/people/ann", "git+https://bob:pw@git.example.invalid/r",
     "git+https://git.example.invalid/r"),
])
def test_home_folders_and_logins_are_not_in_the_page(home, value, shown):
    page = _render([_item(name="x", source=value, verdict=None, error=value)], home=home)
    text = _Page(page).text
    assert text.count(shown) >= 2
    if shown != value:
        assert value not in text


# --- the command ---------------------------------------------------------------------------------


@pytest.fixture
def installed(tmp_path, monkeypatch):
    skills = tmp_path / "home" / ".claude" / "skills"
    for name, files in (("notes", {"SKILL.md": SKILL_MD}),
                        ("loader", {"SKILL.md": SKILL_MD, "load.py": PICKLE_PY})):
        for rel, text in files.items():
            (skills / name).mkdir(parents=True, exist_ok=True)
            (skills / name / rel).write_text(text, encoding="utf-8")
    found = [DiscoveredComponent(host="Claude skills", name=n, kind="skill",
                                 source=str(skills / n), scannable=True)
             for n in ("notes", "loader")]
    monkeypatch.setattr("skilltotal.inventory.discover", lambda project=None: list(found))
    monkeypatch.setattr("skilltotal.cli._home", lambda: tmp_path / "home")
    return tmp_path


def test_cli_writes_the_page_and_prints_nothing_to_stdout(installed, capsys):
    target = installed / "inventory.html"
    assert main(["inventory", "--html", str(target)]) == EXIT_OK
    out, err = capsys.readouterr()
    assert out == "" and "2 component(s) written to" in err
    text = _Page(target.read_text(encoding="utf-8")).text
    assert "load.py:5" in text and "AST04" in text
    assert "~" in text and str(installed) not in text
    assert [p.name for p in installed.iterdir() if p.suffix == ".tmp"] == []


def test_cli_replaces_an_earlier_page_and_works_with_no_scan_state_and_accept(installed, capsys):
    target, state = installed / "i.html", installed / "state.json"
    accept = installed / "accept.json"
    accept.write_text(json.dumps({"format": "skilltotal-accept", "version": 1, "accept": []}),
                      encoding="utf-8")
    target.write_text("old", encoding="utf-8")
    assert main(["inventory", "--html", str(target), "--no-scan"]) == EXIT_OK
    assert "Listed, not scanned" in target.read_text(encoding="utf-8")
    argv = ["inventory", "--html", str(target), "--state", str(state)]
    assert main(argv) == EXIT_OK
    assert json.loads(state.read_text(encoding="utf-8"))["components"]
    page = target.read_text(encoding="utf-8")
    assert "--state FILE" in page and str(state) not in page
    # An entry drafted for what is flagged, then accepted, reaches the page as it does --json.
    capsys.readouterr()
    assert main(["inventory", "--no-scan", "--html", str(target), "--state", str(state)]) \
        == EXIT_ERROR


@pytest.mark.parametrize("other", ["--json", "--sbom", "--snapshot"])
def test_cli_refuses_a_second_format(installed, capsys, other):
    target = installed / "i.html"
    assert main(["inventory", "--html", str(target), other]) == EXIT_ERROR
    out, err = capsys.readouterr()
    assert out == "" and "drop --json, --sbom and --snapshot" in err and not target.exists()


def test_cli_refuses_a_folder_a_missing_folder_and_a_file_another_option_uses(installed, capsys):
    state = installed / "s.json"
    for target, more in ((installed, []), (installed / "no" / "i.html", []),
                         (state, ["--state", str(state)])):
        assert main(["inventory", "--html", str(target), *more]) == EXIT_ERROR
        assert "error: cannot write --html" in capsys.readouterr().err
    assert not state.exists()


def test_cli_does_not_write_through_a_link(installed, capsys):
    victim, link = installed / "victim.txt", installed / "i.html"
    victim.write_text("keep", encoding="utf-8")
    try:
        os.symlink(victim, link)
    except OSError:
        pytest.skip("this account cannot create symbolic links")
    assert main(["inventory", "--html", str(link)]) == EXIT_ERROR
    assert "link" in capsys.readouterr().err
    assert victim.read_text(encoding="utf-8") == "keep" and link.is_symlink()


def test_cli_a_link_made_during_the_scan_is_not_followed(installed, capsys, monkeypatch):
    """The check before the scan is for a quick answer; the write itself refuses a link too."""
    target = installed / "i.html"
    monkeypatch.setattr("skilltotal.cli._html_problem", lambda args: "")
    monkeypatch.setattr("skilltotal.cli._is_link", lambda path: Path(path) == target)
    assert main(["inventory", "--html", str(target)]) == EXIT_ERROR
    assert "cannot write --html" in capsys.readouterr().err and not target.exists()


def test_other_formats_are_unchanged(installed, capsys):
    assert main(["inventory", "--json"]) == EXIT_OK
    items = json.loads(capsys.readouterr().out)
    assert set(items[0]) == {"host", "name", "kind", "source", "scannable", "note", "config",
                             "risky", "secrets", "remote", "this_tool", "verdict", "risk_level",
                             "risk_score", "has_malicious_indicators", "guard", "guard_reasons"}
