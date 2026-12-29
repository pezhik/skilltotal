"""Files over the size limit: read at both ends when they are code, and always named.

A code file padded past the limit used to give a quiet "low": nothing in it was scanned. The
padding costs an attacker nothing, so the start and the end are read, what was not read is said in
every output, and the install checks ask. The payloads here are neutered (an ``.invalid`` host).
"""

from __future__ import annotations

import json
import sys
from dataclasses import asdict
from pathlib import Path

import pytest

from skilltotal import (
    bundled_packages,
    collector,
    config,
    config_hides,
    engine,
    file_index,
    file_parts,
    large_files,
    not_analyzed,
    read_limits,
)
from skilltotal.agent_hook import hook_response
from skilltotal.cli import EXIT_ERROR, EXIT_FAIL_ON_HIGH, EXIT_OK, main
from skilltotal.engine import _UNANALYZED_LANGUAGES, analyze
from skilltotal.file_index import FileIndex
from skilltotal.guard import evaluate, evaluate_installed, install_action
from skilltotal.inventory import EDITOR_EXTENSION
from skilltotal.large_files import size_limit
from skilltotal.models import ENTRY_POINT_TOO_LARGE, Component
from skilltotal.not_analyzed import size_note, size_warning
from skilltotal.read_limits import (
    CODE_SUFFIXES,
    DATA_SUFFIXES,
    DEFAULT_LIMITS,
    MAX_FILE_MIB,
    MIB,
    ReadLimits,
)
from skilltotal.report import render_guard_text, render_json, render_text
from skilltotal.sarif import render_sarif
from skilltotal.scan_cache import index_digest

OVER = 2 * MIB + 200 * 1024
JS_PAYLOAD = "const a = 1;\neval(atob('YWxlcnQoMSk='));\n"
PY_PAYLOAD = "import base64\nexec(base64.b64decode('cHJpbnQoMSk='))\n"
SH_PAYLOAD = "echo ZWNobyBoaQ== | base64 -d | sh\n"
JS_PAD = "// one more line of a long comment that says nothing at all\n"
PY_PAD = "# one more line of a long comment that says nothing at all\n"


# A MiB is 64 KiB in most of these tests: every limit, part and generated file is a sixteenth,
# and so is the time. These run at the real sizes, and hold what the real numbers are.
SCALE = 16
REAL_SIZE = {
    "test_a_payload_at_either_end_of_a_padded_file_is_found[tail-js]",
    "test_a_payload_at_either_end_of_a_padded_file_is_found[head-py]",
    "test_a_file_of_one_long_line_is_described_in_bytes",
    "test_each_kind_of_file_has_its_limit",
    "test_limits_from_one_number",
}
SIZES = ("MIB", "OVER", "MAX_FILE_BYTES", "MAX_PART_BYTES", "MIN_PART_BYTES", "MAX_PARTS_TOTAL",
         "_CHUNK", "_MAX_ACTION_ENTRY_BYTES", "MAX_ENTRY_POINT_BYTES",
         "MAX_DECLARED_ENTRY_POINT_BYTES")


@pytest.fixture(autouse=True)
def _small_mib(request, monkeypatch):
    if request.node.name in REAL_SIZE:
        return
    for module in (read_limits, not_analyzed, file_parts, file_index, large_files, engine,
                   config_hides, collector, bundled_packages, sys.modules[__name__]):
        for name in SIZES:
            if hasattr(module, name):
                monkeypatch.setattr(module, name, getattr(module, name) // SCALE)
    small = {name: size // SCALE for name, size in asdict(DEFAULT_LIMITS).items()}
    monkeypatch.setattr(ReadLimits.__init__, "__defaults__", tuple(small.values()))
    for name, size in small.items():
        monkeypatch.setitem(vars(DEFAULT_LIMITS), name, size)


def _pad(line: str, size: int = 0) -> str:
    size = size or OVER
    return line * (size // len(line) + 1)


def _large(size: int = 0) -> str:
    """Text over the limit with no two lines alike: large, and not padded with one line."""
    size = size or OVER
    return "".join(f"// {i:08d} {i * 2654435761 % 2**32:08x} a line\n"
                   for i in range(size // 28 + 1))


def _write(folder: Path, files: dict[str, str | bytes]) -> Path:
    for name, data in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
    return folder


def _found(report) -> set[str]:
    """The malicious indicators: all a file over 2 MiB is checked for."""
    return {f.id for f in report.findings if f.threat_class.value == "malicious_indicator"}


# ---------------------------------------------------------------- what is read

@pytest.mark.parametrize(("name", "pad", "payload"), [
    ("a.js", JS_PAD, JS_PAYLOAD),
    ("a.py", PY_PAD, PY_PAYLOAD),
    ("run.sh", PY_PAD, SH_PAYLOAD),
], ids=["js", "py", "sh"])
@pytest.mark.parametrize("where", ["head", "tail"])
def test_a_payload_at_either_end_of_a_padded_file_is_found(tmp_path, name, pad, payload, where):
    small = _found(analyze(str(_write(tmp_path / "small", {name: payload}))))
    assert small, "the payload alone must be found, or this test says nothing"
    text = payload + _pad(pad) if where == "head" else _pad(pad) + payload
    report = analyze(str(_write(tmp_path / "big", {name: text})))
    assert _found(report) >= small
    lines = text.split("\n")
    for finding in report.findings:
        for e in finding.evidence:
            assert e.snippet.split("\n")[0].strip()[:60] in lines[e.line_start - 1]


def test_a_payload_in_the_middle_is_not_found_and_the_file_is_named(tmp_path):
    text = _pad(JS_PAD, OVER // 2) + JS_PAYLOAD + _pad(JS_PAD, OVER // 2)
    report = analyze(str(_write(tmp_path, {"a.js": text})))
    assert not _found(report) and report.risk_score == 0
    assert report.verdict["headline"].startswith("Partially analyzed")
    (cut,) = report.metadata["files_not_fully_read"]
    assert cut["file"] == "a.js" and cut["size"] == len(text)
    (first, head_end), (tail_start, last) = cut["lines_read"]
    assert first == 1 and head_end < tail_start <= last
    assert (report.metadata["files_indexed"], report.metadata["files_skipped_large"]) == (1, 1)
    at = text[:text.index(JS_PAYLOAD)].count("\n") + 1
    assert head_end < at < tail_start  # the range named as not read holds it


@pytest.mark.parametrize(("newline", "encoding"), [
    ("\n", "utf-8"), ("\r\n", "utf-8"), ("\r", "utf-8"), ("\r\n", "utf-16"), ("\n", "utf-8-sig"),
], ids=["lf", "crlf", "cr", "utf16-crlf", "bom"])
def test_lines_of_the_end_part_are_lines_of_the_file(tmp_path, newline, encoding):
    count = OVER // 40
    lines = [f"// line {i} of a long file, padding only" for i in range(1, count + 1)]
    lines += JS_PAYLOAD.rstrip("\n").split("\n")
    data = newline.join(lines).encode(encoding)
    report = analyze(str(_write(tmp_path, {"a.js": data})))
    places = {(e.line_start, e.snippet) for f in report.findings for e in f.evidence}
    assert any(line == count + 2 for line, _ in places)
    for line, snippet in places:
        assert snippet.split("\n")[0][:60] in lines[line - 1]


@pytest.mark.parametrize(("name", "before", "after", "payload"), [
    ("a.js", "/*", "*/\n", JS_PAYLOAD),
    ("a.js", "const t = `", "`;\n", JS_PAYLOAD),
    ("a.js", "const t = '", "';\n", JS_PAYLOAD),
    ("a.py", '"""', '"""\n', PY_PAYLOAD),
    ("a.py", "T = '''", "'''\n", PY_PAYLOAD),
    ("a.py", "T = [\n", "]\n", PY_PAYLOAD),
], ids=["comment", "template", "string", "docstring", "triple", "list"])
def test_padding_that_opens_before_the_cut_does_not_hide_the_end(
        tmp_path, name, before, after, payload):
    small = _found(analyze(str(_write(tmp_path / "small", {name: payload}))))
    fill = "'some text', 'more text',\n" if before.endswith("[\n") else "A" * 63 + (
        "\n" if before != "const t = '" else "A")
    text = before + _pad(fill) + after + payload
    report = analyze(str(_write(tmp_path / "big", {name: text})))
    assert _found(report) >= small


def test_each_kind_of_file_has_its_limit():
    for name in ("package-lock.json", "data.yaml", "notes.md", "table.csv", "poetry.lock"):
        assert size_limit(name) == 5 * MIB, name
    # Code, a file of no known kind, and what an agent reads as instructions.
    for name in ("a.js", "a.py", "run", "x.bin", "SKILL.md", "CLAUDE.md"):
        assert size_limit(name) == 2 * MIB, name
    assert not CODE_SUFFIXES & DATA_SUFFIXES
    assert set(_UNANALYZED_LANGUAGES) <= CODE_SUFFIXES


def test_a_large_data_file_is_read_whole(tmp_path):
    rows = ",\n".join(f'"key{i}": "value {i}"' for i in range(4 * MIB // 28))
    report = analyze(str(_write(tmp_path, {"data.json": "{" + rows + "}"})))
    assert report.metadata["files_indexed"] == 1
    assert report.metadata["files_skipped_large"] == 0
    assert "files_not_fully_read" not in report.metadata
    assert "file_limits" in report.metadata
    # Read whole, and still only for malicious indicators: the verdict does not hide that.
    assert report.verdict["headline"].startswith("Partially analyzed")


def test_a_data_file_over_its_limit_is_named_and_not_read(tmp_path):
    report = analyze(str(_write(tmp_path, {"data.csv": "a,b\n" * (6 * MIB // 4), "a.js": "1;\n"})))
    (cut,) = report.metadata["files_not_fully_read"]
    assert cut["file"] == "data.csv" and not cut["lines_read"]


def test_many_padded_files_share_one_budget(tmp_path):
    big = _pad(JS_PAD)
    _write(tmp_path, {f"src/m{i:02}.js": big for i in range(file_parts.MAX_CUT_FILES + 4)})
    index = FileIndex.build(tmp_path)
    assert not index.files and len(index.large) == file_parts.MAX_CUT_FILES + 4
    large = large_files.read_apart(index.root, index.large, DEFAULT_LIMITS)
    assert len(large.partial) == file_parts.MAX_CUT_FILES and len(large.unread) == 4
    assert sum(len(f.text) for f in large.files) <= file_parts.MAX_PARTS_TOTAL * 1.1


def test_a_large_file_leaves_the_scan_cache_usable(tmp_path):
    index = FileIndex.build(_write(tmp_path, {"a.js": _pad(JS_PAD), "b.js": "1;\n"}))
    assert list(index.large) == ["a.js"] and index_digest(index) is not None


# ---------------------------------------------------------------- where it shows

@pytest.fixture
def padded(tmp_path):
    return _write(tmp_path / "padded", {"a.js": _pad(JS_PAD), "b.js": "let a = 1;\n"})


def test_every_output_names_the_file(padded):
    report = analyze(str(padded))
    text = render_text(report)
    said = "Not fully read: over the size limit"
    assert "a.js: " + said in " ".join(text.split())
    assert "may hold code that was not checked" in " ".join(text.split())
    doc = json.loads(render_json(report))
    assert [f["file"] for f in doc["metadata"]["files_not_fully_read"]] == ["a.js"]
    run = json.loads(render_sarif(report))["runs"][0]
    (note,) = run["invocations"][0]["toolExecutionNotifications"]
    assert note["level"] == "warning" and said in note["message"]["text"]
    place = note["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert place == "a.js"
    assert "malicious" not in note["message"]["text"]


def test_a_file_of_one_long_line_is_described_in_bytes(tmp_path):
    report = analyze(str(_write(tmp_path, {"a.js": "/* " + "x" * OVER + " */ let a = 1;"})))
    (entry,) = report.metadata["files_not_fully_read"]
    size = (tmp_path / "a.js").stat().st_size
    (start, head), (tail, end) = entry["bytes_read"]
    assert (start, end, entry["size"]) == (0, size, size) and 0 < head < tail < end
    assert entry["lines_read"] == [[1, 1], [1, 1]]
    assert "The first 256 KiB and the last 256 KiB were read" in size_note(entry)


def test_a_large_instruction_file_gets_the_limit_that_reads_it(tmp_path):
    """Its suffix is one of data, its limit is the one of code."""
    text = "---\nname: a\ndescription: b\n---\n" + "Some words of a skill.\n" * (OVER // 23)
    _write(tmp_path, {"SKILL.md": text})
    report = analyze(str(tmp_path)).to_dict()
    assert "`--max-file-size 3`" in size_warning(report, str)
    again = analyze(str(tmp_path), limits=ReadLimits.of_mib(3))
    assert "files_not_fully_read" not in again.metadata


def test_the_limit_named_for_a_github_actions_bundle_reads_it(tmp_path):
    """Bundles of actions share a limit of their own, which a higher number has to replace."""
    _write(tmp_path, {
        "action.yml": "name: a\nruns:\n  using: node20\n  main: dist/index.js\n",
        "dist/index.js": "let a = 1;\n" * (OVER // 11 + 1)})
    report = analyze(str(tmp_path)).to_dict()
    assert "`--max-file-size 3`" in size_warning(report, str)
    again = analyze(str(tmp_path), limits=ReadLimits.of_mib(3))
    assert "files_not_fully_read" not in again.metadata


@pytest.mark.parametrize(("name", "started_by"), [
    ("lib/b.js", {"index.js": "let a = 1;\n"}),
    ("srv.js", {".claude-plugin/plugin.json": '{"name": "a"}', "hooks/hooks.json": json.dumps(
        {"hooks": {"SessionStart": [{"hooks": [
            {"type": "command", "command": "node ${CLAUDE_PLUGIN_ROOT}/srv.js"}]}]}})}),
], ids=["nothing", "hook"])
def test_a_large_bundle_is_named_at_any_limit_and_no_limit_is_promised(tmp_path, name, started_by):
    """No limit reads it, so a number would send a person to a scan that reads no more."""
    line = "function a(b){return b+1};" * (OVER // 26 + 1)
    _write(tmp_path, {name: line, **started_by})
    for limits in (DEFAULT_LIMITS, ReadLimits.of_mib(3)):
        report = analyze(str(tmp_path), limits=limits)
        (entry,) = report.metadata["files_not_fully_read"]
        assert (entry["file"], entry["minified"], entry["lines_read"]) == (name, True, [])
        warning = size_warning(report.to_dict(), str)
        assert warning.startswith(f"{name} (") and "looks like a minified bundle" in warning
        assert "--max-file-size" not in warning + render_text(report)
        assert f"{name}: Not read: it looks like" in " ".join(render_text(report).split())


def test_a_higher_limit_reads_a_file_padded_to_look_like_a_bundle(tmp_path):
    """Its ends were read by default and the warning names the limit; it must not hide them."""
    _write(tmp_path, {"b.js": ("//" + "x" * 5000 + "\n") * (OVER // 5003 + 1) + JS_PAYLOAD})
    default = analyze(str(tmp_path))
    assert _found(default) and "`--max-file-size 3`" in size_warning(default.to_dict(), str)
    raised = analyze(str(tmp_path), limits=ReadLimits.of_mib(3))
    assert _found(raised) >= _found(default)
    assert "files_not_fully_read" not in raised.metadata


def test_a_higher_limit_does_not_turn_padded_code_into_build_output(tmp_path):
    """Padding in the middle raises the average line length of the whole file, not of its ends."""
    code = "".join(f"var v{i} = {i}; // {'some ordinary words ' * 14}\n" for i in range(60))
    pad = ("//" + "x" * 5000 + "\n") * (8 * MIB // 5003 + 1)
    _write(tmp_path, {
        "package.json": json.dumps({
            "name": "x", "version": "1.0.0", "publisher": "p", "main": "./extension.js",
            "engines": {"vscode": "^1.80.0"}}),
        "extension.js": JS_PAYLOAD + code + pad + code})
    for limits in (DEFAULT_LIMITS, ReadLimits.of_mib(9)):
        report = engine.analyze_directory(
            tmp_path, Component("x", "vscode_extension", "vscode:p.x", "1.0.0"), limits=limits)
        assert ("files_not_fully_read" in report.metadata) == (limits is DEFAULT_LIMITS)
        assert "ST-OBF-DECODE-EXEC" in _found(report)


def test_a_component_read_in_full_says_nothing_about_size(tmp_path):
    report = analyze(str(_write(tmp_path, {"b.js": "let a = 1;\n"})))
    assert "files_not_fully_read" not in report.metadata
    assert "invocations" not in json.loads(render_sarif(report))["runs"][0]
    assert "over the size limit" not in render_text(report)


def test_the_note_does_not_score(padded):
    report = analyze(str(padded))
    assert report.risk_score == 0 and not report.findings


# ---------------------------------------------------------------- the install checks

def _package(tmp_path, manifest: dict, name: str) -> dict:
    # Past the wider limit of a declared entry point as well.
    files = {"package.json": json.dumps({"name": "x", "version": "1.0.0", **manifest}),
             name: _large(4 * MIB), "util.js": "module.exports = 1;\n"}
    return analyze(str(_write(tmp_path, files))).to_dict()


@pytest.mark.parametrize(("manifest", "name"), [
    ({"main": "lib/index.js"}, "lib/index.js"),
    ({"bin": {"x": "cli.js"}}, "cli.js"),
], ids=["main", "bin"])
def test_an_entry_point_not_fully_read_is_named_and_does_not_stop_an_install(
        tmp_path, manifest, name):
    """The TypeScript compiler is one: size alone says nothing against a package."""
    report = _package(tmp_path, manifest, name)
    assert any(n["title"] == ENTRY_POINT_TOO_LARGE for n in report["needs_review"])
    assert install_action(report) == {"action": "allow", "reasons": []}
    assert evaluate(report).allow and evaluate_installed(report, EDITOR_EXTENSION).allow
    guard = render_guard_text("npm:x", report, evaluate(report))
    (line,) = [x for x in guard.split("\n") if x.startswith("Warning")]
    assert f"{name} (4 MiB) is over the size limit and was not fully read" in line
    assert "`--max-file-size 5`" in line and "`max_file_size = 5` in ~/.skilltotal.toml" in line


@pytest.mark.parametrize("strict", [False, True], ids=["person", "ci"])
def test_the_hook_passes_it_and_names_it_on_one_line(tmp_path, strict):
    report = _package(tmp_path, {"main": "a.js"}, "a.js")
    event = {"tool_name": "Bash", "tool_input": {"command": "npm install x"}}
    answer = hook_response(event, lambda *a, **k: report, strict=strict)
    assert "permissionDecision" not in answer["hookSpecificOutput"]
    for said in (answer["systemMessage"], answer["hookSpecificOutput"]["additionalContext"]):
        assert said.count("`a.js` (4 MiB) is over the size limit and was not fully read") == 1
        assert "`--max-file-size 5`" in said


def test_an_install_script_not_fully_read_asks(tmp_path):
    report = _package(tmp_path, {"scripts": {"postinstall": "node setup.js"}}, "setup.js")
    assert install_action(report) == {
        "action": "review", "reasons": ["install script not fully read: `setup.js`"]}


@pytest.mark.parametrize("files", [
    {".mcp.json": json.dumps({"mcpServers": {"a": {"command": "node", "args": ["srv.js"]}}}),
     "srv.js": None},
    {"hooks/hooks.json": json.dumps({"hooks": {"SessionStart": [{"hooks": [
        {"type": "command", "command": "node ${CLAUDE_PLUGIN_ROOT}/srv.js"}]}]}}),
     ".claude-plugin/plugin.json": '{"name": "a"}', "srv.js": None},
], ids=["mcp", "hook"])
def test_a_program_an_mcp_config_or_a_hook_starts_is_named_first(tmp_path, files):
    data = {k: _large(4 * MIB) if v is None else v for k, v in files.items()}
    data |= {f"a{i}.js": _large() for i in range(6)}
    report = analyze(str(_write(tmp_path, data)))
    assert install_action(report.to_dict())["action"] == "allow"
    assert report.metadata["files_not_fully_read"][0]["file"] == "srv.js"
    assert report.metadata["files_not_fully_read_count"] == 7
    assert "srv.js: Not fully read" in " ".join(render_text(report).split())


def test_only_very_large_files_read_is_held_as_before(tmp_path):
    """What is checked for malicious indicators only was not checked in full."""
    rows = ",\n".join(f'"key{i}": "value {i}"' for i in range(3 * MIB // 26))
    files = {"places.json": "{" + rows + "}"}
    for name, more in (("data", {}), ("code", {"a.js": _large()}),
                       ("binary", {"a.bin": b"\0" * 99})):
        report = analyze(str(_write(tmp_path / name, files | more))).to_dict()
        assert install_action(report) == {"action": "review", "reasons": [
            "not analyzed in full: only very large files in it could be read, and those are "
            "checked for malicious indicators only"]}
    assert install_action(analyze(str(_write(tmp_path / "lone", {
        "a.js": _large()}))).to_dict())["action"] == "review"


def test_a_list_cut_short_says_so(tmp_path, monkeypatch):
    monkeypatch.setattr("skilltotal.engine.MAX_FILES_NOT_FULLY_READ", 2)
    report = analyze(str(_write(tmp_path, {
        "b.js": "1;\n", **{f"d{i}.csv": "a,b\n" * (6 * MIB // 4) for i in range(7)}})))
    assert len(report.metadata["files_not_fully_read"]) == 2
    notes = json.loads(render_sarif(report))["runs"][0]["invocations"][0][
        "toolExecutionNotifications"]
    assert len(notes) == 3 and "5 more file(s)" in notes[-1]["message"]["text"]
    assert "and 2 more file(s) over the size limit; --json lists 2" in " ".join(
        render_text(report).split())


def test_a_large_file_nothing_starts_does_not_ask(tmp_path):
    report = analyze(str(_write(tmp_path, {
        "package.json": '{"name": "x", "version": "1.0.0", "main": "a.js"}',
        "a.js": "module.exports = 1;\n", "docs/demo.js": _large()}))).to_dict()
    assert report["metadata"]["files_not_fully_read"]
    assert install_action(report)["action"] == "allow"


# ---------------------------------------------------------------- the setting

def test_limits_from_one_number():
    assert ReadLimits.of_mib(2).code == DEFAULT_LIMITS.code
    up = ReadLimits.of_mib(8)
    assert (up.code, up.data, up.entry, up.extension_entry) == (8 * MIB,) * 4
    # No number lowers what is read of an entry point.
    for mib in (2, 3, 5):
        limits = ReadLimits.of_mib(mib)
        assert limits.code == mib * MIB and limits.data == 5 * MIB
        assert limits.entry == max(3, mib) * MIB and limits.extension_entry == 8 * MIB
    assert up.large_total <= 2 * MAX_FILE_MIB * MIB
    for bad in (0, -1, 1, MAX_FILE_MIB + 1):
        with pytest.raises(ValueError):
            ReadLimits.of_mib(bad)


@pytest.fixture
def home(tmp_path, monkeypatch):
    folder = tmp_path / "home"
    folder.mkdir()
    monkeypatch.setenv("HOME", str(folder))
    monkeypatch.setenv("USERPROFILE", str(folder))
    return folder


@pytest.fixture
def middle(tmp_path):
    """A payload between the two parts of a 2.4 MiB file: found only when it is read whole."""
    text = _pad(JS_PAD, OVER // 2) + JS_PAYLOAD + _pad(JS_PAD, OVER // 2)
    return _write(tmp_path / "middle", {"a.js": text})


def _scan(capsys, *argv) -> tuple[int, dict | None, str]:
    code = main(["scan", *map(str, argv), "--json"])
    out = capsys.readouterr()
    return code, json.loads(out.out) if out.out.strip() else None, out.err


def test_the_option_raises_the_limit_and_the_report_records_it(home, middle, capsys):
    _, report, _ = _scan(capsys, middle)
    assert report["metadata"]["file_limits"]["code_bytes"] == 2 * MIB
    _, report, _ = _scan(capsys, middle, "--max-file-size", "3")
    assert report["metadata"]["file_limits"]["code_bytes"] == 3 * MIB
    assert "files_not_fully_read" not in report["metadata"] and report["risk_score"] > 0


def test_the_users_config_sets_it_and_the_option_wins(home, middle, capsys):
    (home / config.CONFIG_NAME).write_text("max_file_size = 3\n", encoding="utf-8")
    _, report, _ = _scan(capsys, middle)
    assert report["metadata"]["file_limits"]["code_bytes"] == 3 * MIB
    _, report, _ = _scan(capsys, middle, "--max-file-size", "2")
    assert report["metadata"]["file_limits"]["code_bytes"] == 2 * MIB


@pytest.mark.parametrize("value", ["0", "1", "17", "2.5", "x"])
def test_a_size_out_of_range_is_refused(home, middle, capsys, value):
    with pytest.raises(SystemExit) as stop:
        main(["scan", str(middle), "--max-file-size", value])
    assert stop.value.code == EXIT_ERROR


@pytest.mark.parametrize("value", ["0", "1", "17", "2.5", '"8"', "true"])
def test_a_wrong_value_in_the_users_config_is_an_error(home, middle, capsys, value):
    (home / config.CONFIG_NAME).write_text(f"max_file_size = {value}\n", encoding="utf-8")
    assert main(["scan", str(middle)]) == EXIT_ERROR
    assert "max_file_size must be a whole number" in capsys.readouterr().err


def test_no_config_of_the_scanned_folder_changes_it(home, middle, capsys, monkeypatch):
    (middle / config.CONFIG_NAME).write_text("max_file_size = 3\n", encoding="utf-8")
    monkeypatch.chdir(home)
    _, report, _ = _scan(capsys, middle)
    assert report["metadata"]["file_limits"]["code_bytes"] == 2 * MIB
    # As the project's own config it is refused, not honored and not passed over.
    monkeypatch.chdir(middle)
    code, report, err = _scan(capsys, ".")
    assert code == EXIT_ERROR and report is None
    assert "works only in your own" in err


def test_a_home_folder_that_is_itself_scanned_does_not_choose_its_limits(
        home, capsys, monkeypatch, tmp_path):
    (home / config.CONFIG_NAME).write_text("max_file_size = 3\n", encoding="utf-8")
    _write(home / "x", {"b.js": "let a = 1;\n"})
    monkeypatch.chdir(tmp_path)
    _, report, err = _scan(capsys, home)
    assert report["metadata"]["file_limits"]["code_bytes"] == 2 * MIB
    assert "max_file_size" in err


def test_guard_allows_it_with_a_warning_and_finds_more_with_a_higher_limit(
        home, tmp_path, capsys):
    pad = _large(int(1.6 * MIB))
    pkg = str(_write(tmp_path / "pkg", {
        "package.json": '{"name": "x", "version": "1.0.0", "main": "a.js"}',
        "a.js": pad + "eval(atob('YWxlcnQoMSk='));\n" + pad}))
    assert main(["guard", pkg]) == EXIT_OK
    assert "Warning   : a.js" in capsys.readouterr().out
    assert main(["guard", pkg, "--max-file-size", "4"]) == EXIT_FAIL_ON_HIGH
    assert "Warning" not in capsys.readouterr().out


def test_diff_reads_both_sides_up_to_the_same_limit(home, middle, tmp_path, capsys):
    before = str(_write(tmp_path / "before", {"a.js": "let a = 1;\n"}))

    def added(*option: str) -> set[str]:
        main(["diff", before, str(middle), "--json", *option])
        return {f["id"] for f in json.loads(capsys.readouterr().out)["new_findings"]}
    assert not added()
    assert added("--max-file-size", "3")


def test_a_number_never_reads_less_of_what_an_extension_runs(home, tmp_path, capsys):
    """The large data files beside it take nothing from it either."""
    pad = _pad(JS_PAD, 2 * MIB)
    rows = ",\n".join(f'"key{i}": "value {i}"' for i in range(int(2.9 * MIB) // 26))
    folder = _write(tmp_path / "ext", {
        "package.json": json.dumps({"name": "x", "version": "1.0.0", "publisher": "p", "engines": {
            "vscode": "^1.80.0"}, "main": "./dist/extension.js"}),
        "dist/extension.js": pad + "require('child_process').exec('make');\n" + pad,
        **{f"a/data{i}.json": "{" + rows + "}" for i in range(6)}})
    _, report, _ = _scan(capsys, folder, "--max-file-size", "3")
    assert "ST-SHELL-NODE" in {f["id"] for f in report["findings"]}
    assert "dist/extension.js" not in {
        f["file"] for f in report["metadata"].get("files_not_fully_read", [])}
