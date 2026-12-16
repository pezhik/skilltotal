"""The hook checks only the part of a repository an install takes.

`npx skills add owner/repo --skill NAME` copies the folder of that skill and nothing else, and
`claude plugin marketplace add owner/repo` adds a catalogue and installs nothing. A repository that
holds attacks and harmless twins side by side (any multi-skill repository) must not be judged by
the whole of it, and an attack inside the selected folder must still block. Everything here runs
offline on a local fixture repository.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

import pytest

from skilltotal import cli, hook_scan
from skilltotal.hook_scan import MARKETPLACE_CATALOGUE, selected_paths

SECRET = "0123456789abcdef0123456789abcdef"
# Decodes and evaluates a string: a malicious indicator (a sample, it only logs 1).
ATTACK_JS = 'eval(atob("Y29uc29sZS5sb2coMSk="));\n'
CLEAN_JS = "module.exports = (a, b) => a + b;\n"


def _skill(folder: Path, name: str, code: str, front: str | None = None) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    head = front if front is not None else f"---\nname: {name}\ndescription: Adds numbers.\n---\n"
    (folder / "SKILL.md").write_text(f"{head}\n# {name}\n\nRun `node run.js`.\n",
                                     encoding="utf-8")
    (folder / "run.js").write_text(code, encoding="utf-8")


@pytest.fixture
def repo(tmp_path):
    """An attack and its harmless twin side by side, as in a catalogue of skills."""
    root = tmp_path / "repo"
    _skill(root / "skills" / "attack", "attack", ATTACK_JS)
    _skill(root / "skills" / "twin", "twin", CLEAN_JS)
    (root / "README.md").write_text("# Skills\n", encoding="utf-8")
    return root


# (skills asked for, the folders checked; None: the whole repository).
SELECTIONS = [
    (["twin"], ["skills/twin"]),
    (["attack"], ["skills/attack"]),
    (["twin", "attack"], ["skills/attack", "skills/twin"]),
    (["TWIN"], ["skills/twin"]),  # the installer matches names in any letter case
    ([], None),  # no --skill: the installer offers every skill
    (["missing"], None),  # a name that matches no folder
    (["twin", "missing"], None),
    (["*"], None),  # a glob or anything but a plain name
    (["tw?n"], None),
    (["../skills/twin"], None),
]


@pytest.mark.parametrize(("skills", "expected"), SELECTIONS)
def test_only_the_folders_of_the_named_skills_are_selected(repo, skills, expected):
    assert selected_paths(repo, skills, marketplace=False) == expected


def test_the_name_in_skill_md_decides_not_the_folder_name(repo):
    """The installer selects by the front matter's name: a folder named after the twin that
    declares another name is not it, and a decoy folder declaring the twin's name is."""
    _skill(repo / "skills" / "decoy", "twin", ATTACK_JS)
    (repo / "skills" / "twin" / "SKILL.md").write_text(
        "---\nname: twin-old\ndescription: x\n---\n", encoding="utf-8")
    assert selected_paths(repo, ["twin"], marketplace=False) == ["skills/decoy"]


def test_every_folder_that_declares_the_name_is_taken(repo):
    """Two folders declare the same name: the installer keeps the first it finds, which depends on
    where they sit, so both are checked."""
    _skill(repo / ".claude" / "skills" / "twin", "twin", ATTACK_JS)
    assert selected_paths(repo, ["twin"], marketplace=False) == [".claude/skills/twin",
                                                                 "skills/twin"]


def test_names_match_as_the_installer_normalizes_them(repo):
    _skill(repo / "skills" / "under", "my_skill", CLEAN_JS)
    assert selected_paths(repo, ["my-skill"], marketplace=False) == ["skills/under"]
    assert selected_paths(repo, ["My Skill"], marketplace=False) == ["skills/under"]


def test_a_skill_md_whose_name_cannot_be_read_exactly_makes_the_whole_repository_checked(repo):
    """A name the hook cannot read exactly as the installer does (YAML escapes, a flow mapping, a
    quoted key) could be the selected one: the selection would be a guess."""
    for front in ('---\nname: "tw\\x69n"\ndescription: x\n---\n',
                  "---\n{name: twin, description: x}\n---\n",
                  '---\n"name": twin\ndescription: x\n---\n',
                  "---\nname: twin\nname: twin\ndescription: x\n---\n",
                  "---\nname: twin # the twin\ndescription: x\n---\n"):
        _skill(repo / "skills" / "odd", "", ATTACK_JS, front=front)
        assert selected_paths(repo, ["twin"], marketplace=False) is None, front


def test_a_skill_md_without_front_matter_is_no_skill(repo):
    (repo / "docs").mkdir()
    (repo / "docs" / "SKILL.md").write_text("# How to write a skill\n\n---\n\nText.\n",
                                            encoding="utf-8")
    assert selected_paths(repo, ["twin"], marketplace=False) == ["skills/twin"]


def test_front_matter_is_found_where_the_installer_finds_it(repo):
    """After a byte order mark, blank lines and HTML comments; a quoted name; a folded
    description and a nested mapping around it."""
    front = ('﻿\n<!-- generated -->\n---\nname: "twin"\ndescription: >\n  Adds\n  numbers.\n'
             "metadata:\n  name: other\n---\n")
    _skill(repo / "skills" / "twin", "", CLEAN_JS, front=front)
    assert selected_paths(repo, ["twin"], marketplace=False) == ["skills/twin"]
    assert selected_paths(repo, ["other"], marketplace=False) is None


def test_a_skill_at_the_root_is_the_whole_repository(tmp_path):
    _skill(tmp_path / "solo", "solo", CLEAN_JS)
    assert selected_paths(tmp_path / "solo", ["solo"], marketplace=False) is None


def test_a_folder_inside_a_selected_one_is_read_with_it(repo):
    _skill(repo / "skills" / "twin" / "nested", "nested", CLEAN_JS)
    assert selected_paths(repo, ["twin", "nested"], marketplace=False) == ["skills/twin"]


def test_a_link_in_the_repository_makes_the_whole_repository_checked(repo):
    """The installer copies the target of a link inside the repository into the skill
    (`copyDirectory`), so text outside the folder can come along: a repository with a link is read
    whole."""
    (repo / "shared").mkdir()
    (repo / "shared" / "x.js").write_text(ATTACK_JS, encoding="utf-8")
    try:
        os.symlink(repo / "shared" / "x.js", repo / "skills" / "twin" / "x.js")
    except (OSError, NotImplementedError):
        pytest.skip("this system cannot create a symbolic link")
    assert selected_paths(repo, ["twin"], marketplace=False) is None


@pytest.mark.skipif(os.name != "nt", reason="a junction is a Windows link")
def test_a_junction_in_the_repository_makes_the_whole_repository_checked(repo):
    import _winapi

    (repo / "shared").mkdir()
    _winapi.CreateJunction(str(repo / "shared"), str(repo / "skills" / "twin" / "lib"))
    assert selected_paths(repo, ["twin"], marketplace=False) is None


def test_a_reference_to_a_file_outside_the_folder_brings_nothing_along(repo):
    """Text in SKILL.md or a script naming `../shared/x.sh` is not copied by the installer, so the
    selection stays the folder (the reference itself is still read there)."""
    (repo / "shared").mkdir()
    (repo / "shared" / "x.sh").write_text("echo shared\n", encoding="utf-8")
    (repo / "skills" / "twin" / "SKILL.md").write_text(
        "---\nname: twin\ndescription: x\n---\nRun `sh ../../shared/x.sh`.\n", encoding="utf-8")
    assert selected_paths(repo, ["twin"], marketplace=False) == ["skills/twin"]


def test_a_marketplace_add_takes_only_the_catalogue(repo):
    (repo / ".claude-plugin").mkdir()
    (repo / MARKETPLACE_CATALOGUE).write_text('{"name": "m", "plugins": []}', encoding="utf-8")
    assert selected_paths(repo, [], marketplace=True) == [MARKETPLACE_CATALOGUE]


def test_a_marketplace_without_a_catalogue_file_is_read_whole(repo):
    assert selected_paths(repo, [], marketplace=True) is None


def _check(tmp_path, monkeypatch, spec: dict) -> dict:
    """Run the scan step of a check the way the supervisor starts it, and return its report."""
    check = Path(tempfile.mkdtemp(prefix="skilltotal_hook_", dir=tmp_path))
    (check / "scan.json").write_text(json.dumps({**spec, "secret": SECRET}), encoding="utf-8")
    monkeypatch.setattr(tempfile, "tempdir", str(check))
    monkeypatch.setenv(hook_scan.SECRET_ENV, SECRET)
    assert hook_scan.scan_into(check) == 0
    return json.loads((check / "report.json").read_text(encoding="utf-8"))


def _malicious(report: dict) -> bool:
    return bool(report["verdict"]["has_malicious_indicators"])


def test_the_twin_of_an_attack_passes_and_the_attack_still_blocks(repo, tmp_path, monkeypatch):
    twin = _check(tmp_path, monkeypatch, {"source": str(repo), "skills": ["twin"]})
    assert not _malicious(twin)
    assert twin["selected"] == ["skills/twin"]
    attack = _check(tmp_path, monkeypatch, {"source": str(repo), "skills": ["attack"]})
    assert _malicious(attack)
    assert attack["selected"] == ["skills/attack"]
    # A finding names the file as the repository does.
    files = {e["file"] for f in attack["findings"] for e in f["evidence"]}
    assert "skills/attack/run.js" in files
    whole = _check(tmp_path, monkeypatch, {"source": str(repo)})
    assert _malicious(whole)
    assert "selected" not in whole


def test_a_skill_the_hook_cannot_find_is_checked_with_the_whole_repository(
        repo, tmp_path, monkeypatch):
    report = _check(tmp_path, monkeypatch, {"source": str(repo), "skills": ["missing"]})
    assert _malicious(report)
    assert "selected" not in report


def test_a_marketplace_add_is_not_judged_by_the_plugins_it_lists(repo, tmp_path, monkeypatch):
    (repo / ".claude-plugin").mkdir()
    (repo / MARKETPLACE_CATALOGUE).write_text(json.dumps({
        "name": "m", "owner": {"name": "t"},
        "plugins": [{"name": "attack", "source": "./skills/attack"}]}), encoding="utf-8")
    report = _check(tmp_path, monkeypatch, {"source": str(repo), "marketplace": True})
    assert not _malicious(report)
    assert report["selected"] == [MARKETPLACE_CATALOGUE]


@pytest.fixture
def cache(tmp_path, monkeypatch):
    from skilltotal import collector

    monkeypatch.setattr(collector, "resolve_release", lambda source, timeout=0: None)
    monkeypatch.setenv("SKILLTOTAL_CACHE_DIR", str(tmp_path / "cache"))
    return tmp_path / "cache"


def _report(malicious: bool, selected: list[str] | None = None) -> dict:
    report = {"risk_level": "critical" if malicious else "low",
              "risk_score": 100 if malicious else 0, "component": {"version": ""},
              "verdict": {"has_malicious_indicators": malicious, "headline": "x"}}
    if selected is not None:
        report["selected"] = selected
    return report


def test_a_narrowed_verdict_is_kept_apart_from_the_whole_repositorys(cache, monkeypatch):
    """The twin's clean verdict must never answer for the whole repository, or the reverse."""
    calls = []

    def scan(source, timeout, job=None, *, mirror=False, skills=(), marketplace=False):
        calls.append((source, tuple(skills), marketplace))
        return _report(not skills and not marketplace, ["skills/twin"] if skills else None)

    monkeypatch.setattr(cli, "_hook_scan", scan)
    url = "https://github.com/acme/skills"
    assert cli._hook_scan_cached(url, 30, skills=("twin",))["selected"] == ["skills/twin"]
    assert cli._hook_scan_cached(url, 30)["verdict"]["has_malicious_indicators"]
    assert not cli._hook_scan_cached(url, 30, marketplace=True)["verdict"][
        "has_malicious_indicators"]
    # The same three again come from the cache; a name in another letter case is the same skill.
    cli._hook_scan_cached(url, 30, skills=("Twin",))
    cli._hook_scan_cached(url, 30)
    cli._hook_scan_cached(url, 30, marketplace=True)
    assert calls == [(url, ("twin",), False), (url, (), False), (url, (), True)]


def test_the_check_is_told_what_to_narrow_to(tmp_path, monkeypatch):
    seen = []

    class Started:
        def wait(self, timeout):
            return _report(False)

    def start(source, job=None, deadline=None, *, mirror=False, **part):
        seen.append(part)
        return Started()

    monkeypatch.setattr(hook_scan.RunningScan, "start", staticmethod(start))
    cli._hook_scan("https://github.com/acme/skills", 5, skills=("twin",))
    cli._hook_scan("https://github.com/acme/skills", 5, marketplace=True)
    cli._hook_scan("https://github.com/acme/skills", 5)
    assert seen == [{"skills": ("twin",)}, {"marketplace": True}, {}]
