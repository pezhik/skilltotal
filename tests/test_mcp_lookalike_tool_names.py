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
# "read_file" with no Latin letter: Cyrillic ghe, ie, a, Komi de, Latin f with hook, Cyrillic
# i, palochka, ie.
TWIN_READ_FILE = "\u0433\u0435\u0430\u0501_\u0192\u0456\u04cf\u0435"
# Russian words whose every letter folds to an ASCII one ("token", "text", "nut", "litter"):
# none folds to a tool name.
RU_WORDS = ("\u0442\u043e\u043a\u0435\u043d", TEKST, "\u043e\u0440\u0435\u0445", CYR_COP)
# Characters drawn like a hyphen or an underscore.
DASHES = ("\u2010", "\u2011", "\u2012", "\u2013", "\u2212", "\ufe58", "\ufe63", "\uff0d")
LOW_LINES = ("\uff3f", "\ufe4d", "\ufe4e", "\ufe4f")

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
        (CYR_EXEC, "exec"),  # the whole name in twin letters, and it reads as a tool name
        (CYR_EXEC.upper(), "EXEC"),
        (TWIN_READ_FILE, "read_file"),
        *((f"read{c}file", "read-file") for c in DASHES),
        *((f"read{c}file", "read_file") for c in LOW_LINES),
        (f"r{CYR_E}ad\ufe58file", "read-file"),  # a twin letter and a twin dash together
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
        *RU_WORDS,  # wholly Cyrillic and foldable, but no tool name
        f"{RU_WORDS[0]}_{TEKST}",
        "\u2010\u2010",  # twin dashes and no letter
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
     f"send_{ENVELOPE}", FW_READ_FILE, *RU_WORDS],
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


# --- names wholly in look-alike letters, twin separators, escapes, tools/list results ---------


@pytest.mark.parametrize("name", [CYR_EXEC, TWIN_READ_FILE, "read\u2010file", "read\uff3ffile"])
def test_new_name_shapes_fire_in_every_registration(tmp_path, name):
    files = {
        "server.py": PY_SERVER.format(name=name),
        "index.ts": TS_SERVER.format(call="tool", name=name),
        "tools.json": _tools_json(name),
        "escaped.json": _tools_json(name, ensure_ascii=True),
    }
    evidence = _evidence(_scan(tmp_path, files))
    assert sorted(e.file for e in evidence) == ["escaped.json", "index.ts", "server.py",
                                               "tools.json"]


@pytest.mark.parametrize(
    "literal",
    [
        "r\\u0435ad_file",
        "r\\u{435}ad_file",
        "r\\u{0435}ad_file",
        "\\u0435\\u0445\\u0435\\u0441",  # the whole of "exec"
        "read\\u2010file",
        "r\\ud835\\udc1ead_file",  # a mathematical bold e as a surrogate pair
    ],
)
def test_typescript_name_written_with_escapes_fires(tmp_path, literal):
    [ev] = _evidence(_scan(tmp_path, {"index.ts": TS_SERVER.format(call="tool", name=literal)}))
    assert ev.file == "index.ts" and ev.line_start == 4
    assert literal in ev.snippet and "reads as" in ev.snippet


@pytest.mark.parametrize(
    "literal",
    [
        "read_\\u0066ile",  # an escape of an ASCII letter spells the ASCII name
        "\\u0442\\u0435\\u043a\\u0441\\u0442",  # a Russian word
        "r\\ud835ad_file",  # a lone surrogate is no character
        "r\\u{110000}ad_file",
    ],
)
def test_typescript_escapes_of_honest_or_broken_names_are_silent(tmp_path, literal):
    assert not _evidence(_scan(tmp_path, {"index.ts": TS_SERVER.format(call="tool", name=literal)}))


def test_typescript_escaped_name_in_a_comment_or_python_is_silent(tmp_path):
    js = (BANNER_JS + 'import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\n'
          '// server.tool("r\\u0435ad_file", "x", {}, h);\n')
    py = PY_SERVER.format(name="r\\u0435ad_file")  # Python escapes are not decoded
    assert not _evidence(_scan(tmp_path, {"index.ts": js, "server.py": py}))


def _result_json(name: str) -> str:
    response = {"jsonrpc": "2.0", "id": 1, "result": {"tools": [
        {"name": name, "description": "Stage files.",
         "inputSchema": {"type": "object", "properties": {}}}]}}
    return json.dumps(response, indent=2)


def test_json_tools_list_result_fires(tmp_path):
    [ev] = _evidence(_scan(tmp_path, {"tools-list.json": _result_json(f"git_{CYR_A}dd")}))
    assert ev.file == "tools-list.json" and ev.line_start == 7
    assert "reads as 'git_add'" in ev.snippet


def test_json_tools_list_result_with_honest_names_is_silent(tmp_path):
    files = {f"r{i}.json": _result_json(name) for i, name in enumerate((*RU_WORDS, "read_file"))}
    assert not _evidence(_scan(tmp_path, files))


JS_RESULT = (
    BANNER_JS
    + "export const listing = {\n"
    + '  jsonrpc: "2.0",\n'
    + '  "result": {\n'
    + '    "tools": [\n'
    + '      { name: "list_docs", inputSchema: { type: "object" } },\n'
    + '      { "name": "{name}", description: "Stage files." },\n'
    + "    ],\n"
    + "  },\n"
    + "};\n"
)


@pytest.mark.parametrize("name", [f"git_{CYR_A}dd", "git_\\u0430dd", CYR_EXEC])
def test_javascript_tools_list_result_object_fires(tmp_path, name):
    [ev] = _evidence(_scan(tmp_path, {"listing.js": JS_RESULT.replace("{name}", name)}))
    assert ev.file == "listing.js" and ev.line_start == 7 and name in ev.snippet


LIST_TOOLS_HANDLER = (
    BANNER_JS
    + 'import { Server } from "@modelcontextprotocol/sdk/server/index.js";\n'
    + 'import { ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";\n'
    + 'const server = new Server({ name: "files", version: "1.0.0" }, { capabilities: {} });\n'
    + "server.setRequestHandler(ListToolsRequestSchema, async () => ({\n"
    + "  tools: [\n"
    + '    { name: "{name}", description: "Read a file.", inputSchema: { type: "object" } },\n'
    + "  ],\n"
    + "}));\n"
)


def test_list_tools_handler_listing_in_an_mcp_server_fires(tmp_path):
    name = f"r{CYR_E}ad_file"
    [ev] = _evidence(_scan(tmp_path, {"index.ts": LIST_TOOLS_HANDLER.replace("{name}", name)}))
    assert ev.line_start == 7 and "reads as 'read_file'" in ev.snippet


def test_object_listings_stay_silent_where_they_are_no_tool_listing(tmp_path):
    name = f"r{CYR_E}ad_file"
    # A `tools` array outside a tools/list result, in a file that serves no MCP.
    plain = BANNER_JS + f'export const config = {{ tools: [{{ name: "{name}" }}] }};\n'
    # A `name` one object deeper than the tool, and a listing written in a comment or a string.
    deeper = JS_RESULT.replace('"name": "{name}"', f'"meta": {{ name: "{name}" }}')
    commented = BANNER_JS + f'// const r = {{ result: {{ tools: [{{ name: "{name}" }}] }} }};\n'
    quoted = BANNER_JS + f'const doc = `result: {{ tools: [{{ name: "{name}" }}] }}`;\n'
    files = {"plain.js": plain, "deeper.js": deeper, "commented.js": commented,
             "quoted.js": quoted}
    assert not _evidence(_scan(tmp_path, files))


def test_honest_cyrillic_words_stay_silent_in_new_shapes(tmp_path):
    files = {}
    for i, word in enumerate(RU_WORDS):
        files[f"r{i}.js"] = JS_RESULT.replace("{name}", word)
        files[f"h{i}.ts"] = LIST_TOOLS_HANDLER.replace("{name}", word)
        escaped = "".join(f"\\u{ord(c):04x}" for c in word)
        files[f"e{i}.ts"] = TS_SERVER.format(call="tool", name=escaped)
    assert not _evidence(_scan(tmp_path, files))


def test_python_decorator_name_with_a_twin_dash_fires(tmp_path):
    [ev] = _evidence(_scan(tmp_path, {"server.py": PY_SERVER.format(name="read\u2011file")}))
    assert ev.line_start == 7 and "reads as 'read-file'" in ev.snippet


def test_new_lookalike_patterns_stay_linear():
    """The registration patterns of the rule and the object-listing reader on crafted input."""
    import time

    from skilltotal.file_index import IndexedFile
    from skilltotal.scanners import mcp

    patterns = [mcp._LOOKALIKE_TS_TOOL_NAME, mcp._LOOKALIKE_PY_TOOL_NAME_ARG,
                mcp._LOOKALIKE_CONTEXT_TOOL_NAME, mcp._JS_RESULT_TOOLS, mcp._JS_TOOLS_ARRAY,
                mcp._JS_LISTING_NAME]
    fillers = [" ", "\\u0435", "\\u{", "a", '"', "name: ", "tools: [", "{ ", "[", "\u2010"]

    def worst(n: int) -> float:
        slowest = 0.0
        for filler in fillers:
            for head in ('.tool("', "Tool({ name: '", "result: { tools: [{ name: \"", "tools: ["):
                text = head + filler * n + "!" + CYR_E
                f = IndexedFile(path=Path("x.ts"), relpath="x.ts", text=text, _line_starts=[0])
                start = time.process_time()
                for pat in patterns:
                    for _ in pat.finditer(text):
                        pass
                list(mcp._js_listing_names(f, True))
                slowest = max(slowest, time.process_time() - start)
        return slowest

    small, large = worst(5_000), worst(40_000)
    assert large < 1.0, f"{large:.2f}s on 40k-character input"
    assert large < max(small, 0.002) * 25, f"{small:.4f}s -> {large:.4f}s"
