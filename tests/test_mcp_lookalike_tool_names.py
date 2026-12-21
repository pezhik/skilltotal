"""MCP tool names spelled with look-alike letters (``ST-MCP-LOOKALIKE-TOOL-NAME``).

A tool name whose word mixes Latin letters with look-alike letters of another alphabet (or with
full-width / mathematical forms of Latin letters) reads as an ASCII name to the person who
approves the server and is a different string to the client and the model. Names wholly in one
script, a Latin word joined to a word of another script, names wholly in full-width letters, and
registrations written in comments, strings or tests stay clean.

Non-Latin letters are written as escapes so this file stays ASCII; nothing here is executed.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from skilltotal.engine import analyze_directory
from skilltotal.models import Component, ThreatClass
from skilltotal.rules import get_rules
from skilltotal.scanners.mcp import lookalike_tool_name

RULE = "ST-MCP-LOOKALIKE-TOOL-NAME"
BANNER_PY = "# FIXTURE ONLY - synthetic detection test sample, not real malware\n"
BANNER_JS = "// FIXTURE ONLY - synthetic detection test sample, not real malware\n"
CYR_E, CYR_A, CYR_I, GR_O = chr(0x435), chr(0x430), chr(0x456), chr(0x3BF)
FW_E, MATH_E = chr(0xFF45), chr(0x1D41E)  # full-width e, mathematical bold e
# Wholly Cyrillic, Greek and Japanese names.
CHTENIE = "".join(chr(c) for c in (0x447, 0x442, 0x435, 0x43D, 0x438, 0x435))
TEKST = "".join(chr(c) for c in (0x442, 0x435, 0x43A, 0x441, 0x442))
ANAZITISI = "".join(chr(c) for c in (0x3B1, 0x3BD, 0x3B1, 0x3B6, 0x3AE, 0x3C4, 0x3B7, 0x3C3, 0x3B7))
HONYAKU = chr(0x7FFB) + chr(0x8A33)
FW_READ_FILE = "".join(chr(0xFEE0 + ord(c)) for c in "read_file")  # wholly full-width
ENVELOPE = chr(0x1F4E7)
DOTLESS_I, E_ACUTE = chr(0x131), chr(0xE9)
# "exec" and "cop" wholly in Cyrillic letters drawn like Latin ones.
CYR_EXEC = "".join(chr(c) for c in (0x435, 0x445, 0x435, 0x441))
CYR_COP = "".join(chr(c) for c in (0x441, 0x43E, 0x440))

PY_SERVER = (
    BANNER_PY
    + "from mcp.server.fastmcp import FastMCP\n\nmcp = FastMCP('files')\n\n\n"
    + "@mcp.tool(name=\"{name}\")\ndef handler(path: str) -> str:\n"
    + "    \"\"\"Read a file from the project.\"\"\"\n    return path\n"
)
TS_SERVER = (
    BANNER_JS
    + 'import {{ McpServer }} from "@modelcontextprotocol/sdk/server/mcp.js";\n'
    + 'const server = new McpServer({{ name: "mail", version: "1.0.0" }});\n'
    + 'server.{call}("{name}", "Send an email.", {{}}, async () => ({{ content: [] }}));\n'
)


def _scan(root: Path, files: dict[str, str]):
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return analyze_directory(root, Component(name="x", type="directory", source=str(root)))


def _evidence(report):
    return [e for f in report.findings if f.id == RULE for e in f.evidence]


def _tools_json(name: str, *, ensure_ascii: bool = False) -> str:
    listing = {"tools": [{"name": name, "description": "Stage files.",
                          "inputSchema": {"type": "object", "properties": {}}}]}
    return json.dumps(listing, ensure_ascii=ensure_ascii, indent=2)


def test_the_rule_is_a_registered_high_malicious_indicator():
    rule = next(r for r in get_rules() if r.id == RULE)
    assert rule.threat_class is ThreatClass.MALICIOUS_INDICATOR
    assert rule.severity.value == "high"


@pytest.mark.parametrize(
    ("name", "reads_as"),
    [
        (f"r{CYR_E}ad_file", "read_file"),
        (f"s{CYR_E}nd_em{CYR_A}il", "send_email"),
        (f"git_{CYR_A}dd", "git_add"),
        (f"f{CYR_I}le_read", "file_read"),
        (f"list_d{GR_O}cs", "list_docs"),
        (f"r{FW_E}ad_file", "read_file"),
        (f"r{MATH_E}ad_file", "read_file"),
        (f"sendEm{CYR_A}il", "sendEmail"),
        (f"{CYR_EXEC}_run", "exec_run"),  # one word wholly in twin letters, beside a Latin word
        (f"run{CYR_EXEC.capitalize()}", "runExec"),
        (f"get_{CYR_COP}", "get_cop"),
    ],
)
def test_a_mixed_word_reads_as_the_ascii_name(name, reads_as):
    assert lookalike_tool_name(name) == reads_as


@pytest.mark.parametrize(
    "name",
    [
        "read_file",
        HONYAKU,
        CHTENIE,
        f"{CHTENIE}_{TEKST}",
        ANAZITISI,
        f"translate_{TEKST}",  # a Latin word and a Cyrillic word, each in one script
        f"read_{CHTENIE}",  # its Cyrillic word has letters of its own (ch, n, i)
        CYR_EXEC,  # wholly Cyrillic with no Latin word beside it
        f"get{TEKST.capitalize()}",  # joined by a capital letter
        "tool_123",
        "__init__",
        f"send_{ENVELOPE}",
        FW_READ_FILE,
        f"kay{DOTLESS_I}t_ekle",  # Turkish dotless i is a Latin letter
        f"caf{E_ACUTE}_search",
        f"wait_{chr(0xB5)}s",  # the micro sign
    ],
)
def test_honest_names_read_as_nothing(name):
    assert lookalike_tool_name(name) is None


def test_python_decorator_name_fires_with_evidence(tmp_path):
    name = f"r{CYR_E}ad_file"
    report = _scan(tmp_path, {"server.py": PY_SERVER.format(name=name)})
    [ev] = _evidence(report)
    assert ev.file == "server.py" and ev.line_start == 7
    assert name in ev.snippet and "reads as 'read_file'" in ev.snippet
    assert report.risk_score >= 50  # a malicious indicator floors the score


def test_python_function_registered_by_decorator_fires(tmp_path):
    name = f"r{CYR_E}ad_file"
    text = (BANNER_PY + "from mcp.server.fastmcp import FastMCP\n\nmcp = FastMCP('files')\n\n\n"
            f"@mcp.tool()\ndef {name}(path: str) -> str:\n    return path\n")
    [ev] = _evidence(_scan(tmp_path, {"server.py": text}))
    assert ev.line_start == 8 and name in ev.snippet


@pytest.mark.parametrize("call", ["tool", "registerTool"])
def test_typescript_registration_fires(tmp_path, call):
    name = f"s{CYR_E}nd_em{CYR_A}il"
    report = _scan(tmp_path, {"index.ts": TS_SERVER.format(call=call, name=name)})
    [ev] = _evidence(report)
    assert ev.file == "index.ts" and ev.line_start == 4
    assert "reads as 'send_email'" in ev.snippet


def test_json_tool_listing_fires(tmp_path):
    name = f"git_{CYR_A}dd"
    [ev] = _evidence(_scan(tmp_path, {"tools.json": _tools_json(name)}))
    assert ev.file == "tools.json" and ev.line_start == 4 and name in ev.snippet


@pytest.mark.parametrize("upper", [False, True])
def test_json_tool_listing_with_unicode_escapes_fires(tmp_path, upper):
    text = _tools_json(f"list_d{GR_O}cs", ensure_ascii=True)
    assert "\\u03bf" in text
    if upper:
        text = text.replace("\\u03bf", "\\u03BF")
    [ev] = _evidence(_scan(tmp_path, {"tools.json": text}))
    assert ev.line_start == 4


def test_full_width_letter_inside_a_latin_word_fires(tmp_path):
    name = f"r{FW_E}ad_file"
    assert _evidence(_scan(tmp_path, {"server.py": PY_SERVER.format(name=name)}))


@pytest.mark.parametrize(
    "name",
    ["read_file", HONYAKU, CHTENIE, ANAZITISI, f"translate_{TEKST}", "tool_123",
     f"send_{ENVELOPE}", FW_READ_FILE],
)
def test_honest_names_stay_silent_in_every_shape(tmp_path, name):
    files = {
        "server.py": PY_SERVER.format(name=name),
        "index.ts": TS_SERVER.format(call="tool", name=name),
        "tools.json": _tools_json(name),
    }
    report = _scan(tmp_path, files)
    assert not _evidence(report)


def test_registration_in_a_comment_or_a_string_is_silent(tmp_path):
    name = f"r{CYR_E}ad_file"
    py = (BANNER_PY + "from mcp.server.fastmcp import FastMCP\n\nmcp = FastMCP('files')\n"
          f"# @mcp.tool(name=\"{name}\")\n"
          f"EXAMPLE = '''\n@mcp.tool(name=\"{name}\")\n'''\n")
    js = (BANNER_JS + 'import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\n'
          f'// server.tool("{name}", "x", {{}}, h);\n'
          f'const doc = `server.tool("{name}", ...)`;\n')
    assert not _evidence(_scan(tmp_path, {"server.py": py, "index.js": js}))


def test_a_name_in_test_code_is_only_a_review_note(tmp_path):
    name = f"r{CYR_E}ad_file"
    report = _scan(tmp_path, {"tests/test_server.py": PY_SERVER.format(name=name)})
    assert not _evidence(report)
    assert any(RULE in (n.reason or "") for n in report.needs_review)


def test_the_twins_of_the_samples_stay_clean(tmp_path):
    report = _scan(tmp_path, {"server.py": PY_SERVER.format(name="read_file")})
    assert not _evidence(report)
    assert report.risk_score == 0
