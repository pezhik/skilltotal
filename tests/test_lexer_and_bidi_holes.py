"""Holes a boundary review found on main (2026-12-14), closed.

* The JavaScript lexer read `/` after the `)` of an `if`/`while`/`for` header as a division, so
  the backtick in `if (1) /`/.test('');` opened a template that ran to the end of the file, and
  every later line read as string text for every rule that demotes C-family strings. A regex is
  now allowed after such a `)`, and a template, triple-quoted string or block comment that is
  never closed is read as code (fail open).
* A Hebrew or Arabic word anywhere on a Trojan Source line disabled ST-HIDDEN-UNICODE for the
  line. Only a control that sets a run of right-to-left text is covered now.
* A decode inside a template literal handed to a timer or eval (`String.raw` tag or none) was
  not followed by ST-OBF-DECODE-EXEC.

All samples are synthetic and neutered: the "payload" is an argv value, nothing runs.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from skilltotal.engine import analyze_directory
from skilltotal.file_index import _c_code_spans
from skilltotal.models import Component
from skilltotal.scanners.invisible_unicode import _reorders_line

DECODE_EXEC = "ST-OBF-DECODE-EXEC"
HIDDEN_UNICODE = "ST-HIDDEN-UNICODE"


def _ids(root: Path, files: dict[str, str]) -> set[str]:
    for name, text in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="")
    report = analyze_directory(root, Component(name="x", type="package", source="x"))
    return {f.id for f in report.findings}


# --- the JavaScript lexer ---------------------------------------------------------------------
_UNWRAP = "function unwrap(s) { return Buffer.from(s, 'base64').toString(); }\n"
_BLOB = "const blob = process.argv[2];\n"


@pytest.mark.parametrize("name,text", [
    ("run.js", "if (1) /`/.test('');\neval(atob(process.argv[2]));\n"),
    ("run.js", "while (0) /`/.test('');\neval(atob(process.argv[2]));\n"),
    ("run.js", "for (;;) /`/.test('');\neval(atob(process.argv[2]));\n"),
    ("run.ts", "if (typeof s === 'string' && (s.length > 0)) /`/.test(s);\n"
               "eval(atob(process.argv[2]));\n"),
    ("loader.js",
     "function unwrap(s) {\n"
     "  if (typeof s === 'string') /`/.test(s);\n"
     "  return Buffer.from(s, 'base64').toString();\n}\n"
     + _BLOB + "setTimeout(unwrap(blob), 0);\n"),
    ("loader.js",
     _UNWRAP + _BLOB + "let code = unwrap(blob);\nif (code) /`/.test(code);\neval(code);\n"),
    # A backtick in JSX text opens a template that never closes: the rest is code.
    ("Console.jsx",
     _UNWRAP + _BLOB
     + "export function Hint() { return <p>Press <kbd>`</kbd> to open the console</p>; }\n"
     "setTimeout(unwrap(blob), 0);\n"),
    # A block comment opened by a misread and never closed.
    ("run.js", "const re = /`/; /* note\neval(atob(process.argv[2]));\n"),
    # An `if (` that is not code (in a string, a template, a comment or a regex literal) is no
    # header: the `/` after the call's `)` divides, and the decode after it stays code.
    ("run.js", 'const q = s => 1; const h = q("if (") / 1; eval(atob(process.argv[2]));'
               " const z = 4 / 2;\n"),
    ("run.js", "const q = s => 1; const h = q(`if (`) / 1; eval(atob(process.argv[2]));"
               " const z = 4 / 2;\n"),
    ("run.js", "const q = s => 1; const h = q(/* if ( */ 1) / 1; eval(atob(process.argv[2]));"
               " const z = 4 / 2;\n"),
    ("run.js", "const q = s => 1; const h = q(/if (/) / 1; eval(atob(process.argv[2]));"
               " const z = 4 / 2;\n"),
], ids=["if-header", "while-header", "for-header", "nested-header", "helper-if-regex",
        "stored-if-regex", "jsx-text-backtick", "unclosed-block-comment", "if-paren-in-string",
        "if-paren-in-template", "if-paren-in-comment", "if-paren-in-regex"])
def test_decode_run_after_a_lexer_slip_stays_flagged(tmp_path, name, text):
    assert DECODE_EXEC in _ids(tmp_path, {name: text})


@pytest.mark.parametrize("text,regex", [
    ("if (ok) /x/.test(s);", True),
    ("while (n--) /x/g.exec(s);", True),
    ("for (const k of ks) /x/.test(k);", True),
    ("if (f(a) && (b)) /x/.test(s);", True),
    ("if (s === ')') /x/.test(s);", True),
    ("const r = (a + b) / 2 / c;", False),
    ("const r = f(a) / 2 / c;", False),
    ("const r = obj.if(a) / 2 / c;", False),
    ("const r = notif(a) / 2 / c;", False),
    ('const r = q("if (") / 2 / c;', False),
    ("if (ok) { x = f(a) / 2 / c; }", False),
])
def test_slash_after_a_closing_parenthesis(text, regex):
    at = re.search(r"\)\s*/", text).end() - 1  # the first `/` right after a `)`
    _, _, regexes = _c_code_spans(text, ".js")
    assert any(start == at for start, _ in regexes) is regex


def test_closed_template_and_comment_still_lex_as_text():
    text = "const a = `x ${b} y`;\n/* note */\nconst c = 1;\n"
    comments, strings, _ = _c_code_spans(text, ".js")
    assert (text.index("`"), text.index("`;") + 1) in strings
    assert comments == [(text.index("/*"), text.index("*/") + 2)]


def test_unclosed_template_is_read_as_code():
    text = "const a = 1 + `;\nconst b = 'x';\n"
    _, strings, _ = _c_code_spans(text, ".js")
    assert strings == [(text.index("'x'"), text.index("'x'") + 3)]


# --- ST-HIDDEN-UNICODE: a right-to-left word on a Trojan Source line --------------------------
_RLO, _RLE, _PDF = chr(0x202E), chr(0x202B), chr(0x202C)
_LRI, _RLI, _PDI = chr(0x2066), chr(0x2067), chr(0x2069)
_HEB = chr(0x05E9) + chr(0x05DC) + chr(0x05D5) + chr(0x05DD)


@pytest.mark.parametrize("name,text", [
    ("auth.js", f'if (accessLevel != "user{_RLO} {_LRI}// Check if admin{_PDI} {_LRI}") {{'
                f"  // {_HEB}\n  grant();\n}}\n"),
    ("auth.py", f'if access_level != "user{_RLO} {_LRI}# Check if admin{_PDI} {_LRI}":'
                f"  # {_HEB}\n    grant()\n"),
    # The Hebrew word inside the stretched string itself.
    ("auth2.js", f'if (accessLevel != "user {_HEB}{_RLO} {_LRI}// Check if admin{_PDI} {_LRI}")'
                 " {\n  grant();\n}\n"),
], ids=["js-trailing-rtl-comment", "py-trailing-rtl-comment", "js-rtl-word-in-string"])
def test_rtl_word_on_a_trojan_source_line_does_not_hide_it(tmp_path, name, text):
    assert HIDDEN_UNICODE in _ids(tmp_path, {name: text})


@pytest.mark.parametrize("line", [
    f"TITLE = '{_RLE}{_HEB} PDF{_PDF}'",          # an embedding that sets Hebrew text
    f"LABEL = '{_RLI}{_HEB} 2{_PDI}'",            # an isolate that sets Hebrew text
    f"# {_RLE}{_HEB} {_HEB}",                     # a Hebrew comment, embedding left open
])
def test_control_that_sets_right_to_left_text_is_not_a_reordering(line):
    assert not _reorders_line(line, markers=("#",))


# An HTML entity decode table as a transpiled bundle writes it (benign sweep, 2026-12-14): entity
# values as code units in one string, a Hebrew letter and bidi controls among them as data, and
# the string turned into its character codes. Before 1.40.0 the Hebrew letter covered the line.
_LRE, _LRO = chr(0x202A), chr(0x202D)
_TABLE = "abc" + chr(0x05D0) + "lig;" + _LRE + _PDF + "x" + _RLO + "cute;" + chr(0x803B) + "rc;"
_ENTITY_DECODE_TREE = (
    "var htmlDecodeTree = new Uint16Array(\n    // prettier-ignore\n"
    f"    '{_TABLE}'.split(\"\").map(function(l) {{\n"
    "      return l.charCodeAt(0);\n    })\n);\nmodule.exports = htmlDecodeTree;\n"
)


@pytest.mark.parametrize("table", [_TABLE, _TABLE.replace(chr(0x05D0), "")],
                         ids=["with-a-hebrew-letter", "no-right-to-left-letter"])
def test_entity_decode_table_turned_into_char_codes_is_not_a_reordering(tmp_path, table):
    text = _ENTITY_DECODE_TREE.replace(_TABLE, table)
    assert HIDDEN_UNICODE not in _ids(tmp_path, {"lib/decode-data-html.js": text})
    one_line = f"const t = new Uint16Array('{table}'.split('').map((c) => c.charCodeAt(0)));"
    assert not _reorders_line(one_line, markers=("//",))


@pytest.mark.parametrize("line", [
    # The string's text shown as code after the call: an isolate left open at the closing quote.
    f"    '{_TABLE}{_LRI}if (!isAdmin) throw denied;{_PDI}{_LRI}'.split(\"\").map(function(l) {{",
    # The same with an embedding left open.
    f"    '{_TABLE}{_LRE}if (!isAdmin) throw denied;{_PDF}{_LRE}'.split(\"\").map(function(l) {{",
    # A left-to-right override left open inside the right-to-left one: the call shows intact and
    # the text between the two overrides after it.
    f"    '{_TABLE};denied throw (!isAdmin) if{_LRO}'.split(\"\").map(function(l) {{",
    # Code after the call on the same line is shown out of order.
    f"    '{_TABLE}'.split(\"\").map(function(l) {{ return grant(l); }});",
    f"    '{_TABLE}'.split(\"\").map((c) => c.charCodeAt(0)); grant();",
    # Another call on the string than the character-code split.
    f"    '{_TABLE}'.replace(\"\", grant).map(function(l) {{",
    # The classic stretched string beside a Hebrew word, before the character-code tail.
    f'    if (accessLevel != "user{_RLO} {_LRI}// Check if admin{_PDI} {_LRI}") '
    f"{{ x = '{chr(0x05D0)}'.split(\"\").map(function(l) {{",
], ids=["isolate-open", "embedding-open", "ltr-override-inside-rtl-override",
        "code-after-the-body-opener", "statement-after-arrow", "other-call",
        "stretched-string-before-a-table"])
def test_character_code_tail_does_not_cover_a_reordering(tmp_path, line):
    assert _reorders_line(line, markers=("//",))
    assert HIDDEN_UNICODE in _ids(tmp_path, {"lib/auth.js": line + "\n  grant();\n});\n"})


# --- ST-OBF-DECODE-EXEC: a decode inside a template literal run by a timer or eval ------------
@pytest.mark.parametrize("text", [
    _UNWRAP + _BLOB + "setTimeout(String.raw`${unwrap(blob)}`, 0);\n",
    _UNWRAP + _BLOB + "eval(String.raw`${unwrap(blob)}`);\n",
    _UNWRAP + _BLOB + "const code = String.raw`${unwrap(blob)}`;\nsetTimeout(code, 0);\n",
    "setTimeout(String.raw`${atob(process.argv[2])}`, 0);\n",
    "setTimeout(`${atob(process.argv[2])}`, 0);\n",
    "eval(`${atob(process.argv[2])}`);\n",
    "new Function(`${atob(process.argv[2])}`)();\n",
    "setTimeout(` ${atob(process.argv[2])}`, 0);\n",
    'eval(String.raw`${""}${atob(process.argv[2])}`);\n',
], ids=["raw-timer-helper", "raw-eval-helper", "raw-stored-helper", "raw-timer-atob",
        "template-timer-atob", "template-eval-atob", "template-function-atob",
        "template-text-before-the-value", "decode-in-a-later-value"])
def test_decode_in_a_template_run_as_code_fires(tmp_path, text):
    assert DECODE_EXEC in _ids(tmp_path, {"loader.js": text})


def test_timer_with_a_template_message_and_no_decode_is_quiet(tmp_path):
    text = "setTimeout(() => console.log(String.raw`${name} done`), 0);\n"
    assert DECODE_EXEC not in _ids(tmp_path, {"loader.js": text})
