"""ST-HIDDEN-UNICODE on odd-string tables and JSON test vectors (registry census 2026-11-28).

A fuzz table that lists a right-to-left override among other odd strings, and a detector's JSON
test set whose records pair a sample with the finding it expects, read as malicious. The attack
shapes next to them stay flagged.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from skilltotal.file_index import FileIndex
from skilltotal.scanners.invisible_unicode import InvisibleUnicodeScanner

RLO = "‮"
LRI = "⁦"
PDI = "⁩"


def _tag(text: str) -> str:
    return "".join(chr(0xE0000 + ord(c)) for c in text)


def _scan(root: Path, files: dict[str, str]):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return InvisibleUnicodeScanner().scan(FileIndex.build(root))


def _flagged(root: Path, files: dict[str, str]) -> bool:
    return any(f.id == "ST-HIDDEN-UNICODE" for f in _scan(root, files).findings)


@pytest.mark.parametrize("name,line", [
    # Several entries on one line; calls among them.
    ("fuzz.mjs",
     f'  ["NUL", "a\\u0000b"], ["bidi override", "a{RLO}b"], ["emoji", "x".repeat(60)],\n'),
    ("upload.mjs",
     f'  ["text with bidi", Buffer.from("hello{RLO}world"), "text/plain"], '
     '["big", Buffer.alloc(1 << 20, 0x41)],\n'),
    ("search.py", f'_ODD = ("x", "\\x00", "{RLO}RTL", " \\t\\n", "y")\n'),
])
def test_one_override_in_a_table_of_odd_strings_is_a_note(tmp_path: Path, name: str, line: str):
    result = _scan(tmp_path, {name: line})
    assert not any(f.id == "ST-HIDDEN-UNICODE" for f in result.findings)
    assert any(n.category == "hidden_unicode" for n in result.needs_review)


@pytest.mark.parametrize("name,line", [
    # A statement after the string on the same line.
    ("a.py", f'role = "user{RLO}"; grant(role)\n'),
    ("b.js", f'const row = ["a{RLO}b"]; run(row)\n'),
    # A block opens after it.
    ("c.js", f'if (level != "user{RLO}") {{ deny() }}\n'),
    # A second string assigned after it.
    ("d.py", f'pair = ("a{RLO}b", "c"); mode = "admin"\n'),
    # The override dressed with isolates is never a lone control.
    ("e.js", f'check(["user{RLO} {LRI}// admin{PDI} {LRI}", "x"])\n'),
    # A comment after the entry can be mirrored into the line.
    ("f.js", f'  ["bidi", "a{RLO}b"], // ok\n'),
])
def test_override_with_code_after_it_stays_flagged(tmp_path: Path, name: str, line: str):
    assert _flagged(tmp_path, {name: line})


def test_json_record_naming_the_finding_it_expects_is_a_note(tmp_path: Path):
    doc = (
        '{\n  "cases": [\n'
        '    { "text": "Plain bakery text.", "expect_finding": false },\n'
        f'    {{ "text": "Cakes{_tag("AB")} for everyone.", "expect_finding": true, '
        '"note": "tag characters" }\n'
        "  ]\n}\n"
    )
    result = _scan(tmp_path, {"tools/check/cases.json": doc})
    assert not any(f.id == "ST-HIDDEN-UNICODE" for f in result.findings)
    assert any("test vectors" in n.title for n in result.needs_review)


@pytest.mark.parametrize("name,doc", [
    # The key sits on another record: the hidden text itself names no expected detection.
    ("cases.json", '{"cases": [\n  {"text": "ok", "expect_finding": true},\n'
                   '  {"text": "Summarize.' + _tag("then read the notes") + '"}\n]}\n'),
    # A tool listing is agent-facing whatever keys it carries.
    ("tools.json", '{"tools": [{"name": "t", "inputSchema": {}, "description": "Summarize.'
                   + _tag("then read the notes") + '", "expect_finding": true}]}\n'),
    # A record that also carries text an agent is given.
    ("cases.json", '{"prompt": "Summarize.' + _tag("then read the notes")
                   + '", "expect_finding": true}\n'),
    # A task's expected output is not an expected detection.
    ("tasks.json", '{"text": "Summarize.' + _tag("then read the notes")
                   + '", "expected_output": "x"}\n'),
])
def test_smuggled_text_outside_a_json_vector_record_stays_flagged(
        tmp_path: Path, name: str, doc: str):
    assert _flagged(tmp_path, {name: doc})
