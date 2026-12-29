"""A file over the size limit is not read, and the report says so and lists it with its size.

It is a needs_review note, never a finding, and it does not move the score.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from skilltotal import engine, file_index
from skilltotal.engine import analyze
from skilltotal.guard import evaluate
from skilltotal.models import (
    ACTION_CODE_NOT_READ,
    ENTRY_POINT_TOO_LARGE,
    FILES_TOO_LARGE,
    NOTHING_READ,
    UNANALYZED_INSTALL_SCRIPT,
    UNANALYZED_LOADED_CODE,
    NeedsReview,
)
from skilltotal.report import render_json, render_text
from skilltotal.sarif import render_sarif

MIB = 1024 * 1024
DECODE = "eval(Buffer.from('Y29uc29sZS5sb2coJ2ZpeHR1cmUnKQ==', 'base64').toString());\n"
SMALL_JS = "module.exports = 1;\n"


def _manifest(**extra) -> str:
    return json.dumps({"name": "date-pad-kit", "version": "1.0.0", "main": "run.js", **extra})


def _over(size: int, line: str = "// a line\n") -> str:
    return (line * (size // len(line) + 1))[:size] + "\n"


def _write(root: Path, files: dict[str, str]) -> str:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("utf-8"))
    return str(root)


ACTION = "name: a\ndescription: b\nruns:\n  using: node20\n  main: dist/index.js\n"


@pytest.mark.parametrize("files, name, title", [
    ({"package.json": _manifest(), "run.js": SMALL_JS,
      "lib/a.js": _over(2 * MIB) + DECODE}, "lib/a.js", FILES_TOO_LARGE),
    ({"package.json": _manifest(), "run.js": _over(3 * MIB) + DECODE},
     "run.js", ENTRY_POINT_TOO_LARGE),
    ({"package.json": _manifest(scripts={"postinstall": "node setup.js"}), "run.js": SMALL_JS,
      "setup.js": _over(3 * MIB) + DECODE}, "setup.js", UNANALYZED_INSTALL_SCRIPT),
    ({"action.yml": ACTION, "dist/index.js": _over(3 * MIB) + DECODE},
     "dist/index.js", ACTION_CODE_NOT_READ),
    ({"package.json": _manifest(), "run.js": "require('./vendor/x/a.js');\n",
      "vendor/x/a.js": _over(2 * MIB) + DECODE}, "vendor/x/a.js", UNANALYZED_LOADED_CODE),
], ids=["any-file", "entry-point", "install-script", "action", "loaded"])
def test_a_large_file_is_listed_with_its_size_in_every_format(tmp_path, files, name, title):
    report = analyze(_write(tmp_path, files))
    assert report.risk_score == 0
    assert not [f for f in report.findings if f.id != "ST-INSTALL-NPM"]  # the manifest's own
    note = next(n for n in report.needs_review if n.title == title)
    size = (tmp_path / name).stat().st_size
    assert note.large_files == {"files": [{"file": name, "size_bytes": size}], "more": 0}
    assert name in note.reason and " MiB)" not in note.reason
    assert re.search("[Nn]othing in (it|them) was checked|was not checked", note.reason)

    shown = "2.01" if size < 3 * MIB else "3.01"
    lines = render_text(report).splitlines()
    assert f"      - {name} ({shown} MiB)" in lines
    [in_json] = [n for n in json.loads(render_json(report))["needs_review"] if n["title"] == title]
    assert in_json == note.to_dict() and in_json["large_files"] == note.large_files
    run = json.loads(render_sarif(report, uri_prefix="pkg"))["runs"][0]
    assert len(run["results"]) == len(report.findings)
    [invocation] = run["invocations"]
    assert invocation["executionSuccessful"] is True
    [told] = [n for n in invocation["toolExecutionNotifications"]
              if n["message"]["text"] == f"{title}: {note.reason}"]
    assert told["properties"] == {"large_files": note.large_files}
    [place] = told["locations"]
    assert place["physicalLocation"]["artifactLocation"]["uri"] == f"pkg/{name}"


def test_the_list_holds_a_hundred_files_and_counts_the_rest(tmp_path, monkeypatch):
    for module in (engine, file_index):
        monkeypatch.setattr(module, "MAX_FILE_BYTES", 2000)
    files = {f"data/{i:03}.txt": _over(3000) for i in range(102)}
    report = analyze(_write(tmp_path, {
        "package.json": _manifest(), "run.js": SMALL_JS, **files, "zz/last.js": _over(3000)}))
    note = next(n for n in report.needs_review if n.title == FILES_TOO_LARGE)
    assert len(note.large_files["files"]) == 100 and note.large_files["more"] == 3
    assert note.large_files["files"][0]["file"] == "zz/last.js"  # code comes first
    assert "      ... and 3 more" in render_text(report).splitlines()


def test_the_text_of_every_note_is_that_of_1_76(tmp_path):
    """`diff` compares it, also with a saved report: no sizes, and five names."""
    big = _over(3 * MIB)
    report = analyze(_write(tmp_path, {
        "package.json": _manifest(scripts={"postinstall": "node setup.js"}), "setup.js": big,
        "run.js": "".join(f"require('./vendor/x/{i}.js');\n" for i in range(7)),
        **{f"vendor/x/{i}.js": big for i in range(7)},
        **{f"data/{i}.txt": big for i in range(7)},
        **{f"a{i}/action.yml": ACTION for i in range(7)},
        **{f"a{i}/dist/index.js": big for i in range(7)}}))
    notes = {n.title: n for n in report.needs_review}
    reasons = {title: n.reason for title, n in notes.items()}
    assert reasons[UNANALYZED_INSTALL_SCRIPT] == (
        "package.json runs setup.js at install time (postinstall), and it was not analyzed: it is "
        "larger than 2 MiB. Nothing in it was checked, so read it before installing.")
    assert reasons[ACTION_CODE_NOT_READ] == (
        "action.yml names these files as what the runner starts, and they were not read: "
        + "; ".join(f"a{i}/dist/index.js (too large)" for i in range(5))
        + "; and 2 more. What the action does was not checked.")
    shown = ", ".join(f"vendor/x/{i}.js" for i in range(5))
    assert f": {shown}, and 2 more." in reasons[UNANALYZED_LOADED_CODE]
    shown = ", ".join(f"data/{i}.txt" for i in range(5))
    assert reasons[FILES_TOO_LARGE] == (
        f"7 text file(s) larger than 2 MiB were not read: {shown}, and 2 more. "
        "Nothing in them was checked.")
    listed = [f["file"] for n in notes.values() if n.large_files for f in n.large_files["files"]]
    assert len(listed) == len(set(listed)) == 22  # every one of them, under one note


def test_two_notes_that_differ_only_in_the_sizes_are_the_same_note():
    """Whatever compares or de-duplicates notes must not see a grown file as another note."""
    def note(size):
        return NeedsReview("coverage", FILES_TOO_LARGE, "r", "a.txt", large_files={
            "files": [{"file": "a.txt", "size_bytes": size}], "more": 0})
    assert note(3 * MIB) == note(4 * MIB) == NeedsReview("coverage", FILES_TOO_LARGE, "r", "a.txt")


def test_a_hostile_name_stays_on_its_line(tmp_path):
    note = NeedsReview("coverage", FILES_TOO_LARGE, "r", large_files={
        "files": [{"file": "a\n\x1b[2Kb\ud800.txt", "size_bytes": 3 * MIB}], "more": 0})
    report = analyze(_write(tmp_path, {"run.js": SMALL_JS}))
    report.needs_review = [note]
    [line] = [x for x in render_text(report).splitlines() if "3.00 MiB" in x]
    assert "\x1b" not in line and line.startswith("      - a")
    for text in (render_json(report), render_sarif(report)):
        assert "<U+D800>" in text
        text.encode("utf-8")


def test_a_link_out_of_the_component_is_not_measured(tmp_path):
    outside = tmp_path / "outside.js"
    outside.write_text(_over(3 * MIB), encoding="utf-8")
    root = tmp_path / "pkg"
    _write(root, {"run.js": SMALL_JS})
    index = file_index.FileIndex.build(root)
    note = NeedsReview("coverage", FILES_TOO_LARGE, "r")
    assert engine._with_large_files(index, ["../outside.js", "missing.js"], note) is note


def test_no_large_file_leaves_no_trace(tmp_path):
    report = analyze(_write(tmp_path, {
        "package.json": _manifest(), "run.js": _over(2 * MIB - 100)}))
    assert FILES_TOO_LARGE not in [n.title for n in report.needs_review]
    assert "invocations" not in json.loads(render_sarif(report))["runs"][0]


def test_a_component_of_large_files_only_is_held_for_review(tmp_path):
    report = analyze(_write(tmp_path, {"a.js": _over(2 * MIB) + DECODE}))
    assert report.risk_score == 0
    assert {NOTHING_READ, FILES_TOO_LARGE} <= {n.title for n in report.needs_review}
    assert not evaluate(report.to_dict()).allow


def test_large_files_cost_no_scan_time(tmp_path, monkeypatch):
    """Two scripts of 2 MiB beside a payload took minutes to scan, longer than the install hook
    waits, so the hook asked where it had blocked. They are not given to any scanner."""
    seen: set[str] = set()
    real = engine.run_scanners

    def spy(index, *args, **kwargs):
        seen.update(f.relpath for f in index.files)
        return real(index, *args, **kwargs)

    monkeypatch.setattr(engine, "run_scanners", spy)
    report = analyze(_write(tmp_path, {
        "package.json": _manifest(), "run.js": DECODE,
        "lib/a.ps1": _over(2 * MIB, "iex (iwr x);"), "lib/b.ps1": _over(2 * MIB, "iex (iwr x);")}))
    assert seen == {"package.json", "run.js"}
    assert report.risk_score == 50 and not evaluate(report.to_dict()).allow
    note = next(n for n in report.needs_review if n.title == FILES_TOO_LARGE)
    assert "lib/a.ps1" in note.reason and "lib/b.ps1" in note.reason
