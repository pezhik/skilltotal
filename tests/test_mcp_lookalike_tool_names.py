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


def test_escaped_name_in_a_comment_or_a_raw_string_is_silent(tmp_path):
    js = (BANNER_JS + 'import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\n'
          '// server.tool("r\\u0435ad_file", "x", {}, h);\n')
    commented = PY_SERVER.format(name="read_file") + '# @mcp.tool(name="r\\u0435ad_file")\n'
    # A raw string holds the backslash itself: no escape is decoded.
    raw = PY_SERVER.format(name="r\\u0435ad_file").replace('name="', 'name=r"')
    assert not _evidence(_scan(tmp_path, {"index.ts": js, "commented.py": commented,
                                          "raw.py": raw}))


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


# --- Python escapes, `\x` escapes, template literals, tools.push, batches of results -----------

PY_REGISTRATIONS = {
    "name argument": '@mcp.tool(name="{name}")\ndef handler(path: str) -> str:\n    return path\n',
    "u prefix": '@mcp.tool(name=u"{name}")\ndef handler(path: str) -> str:\n    return path\n',
    "first argument": "@mcp.tool('{name}')\ndef handler(path: str) -> str:\n    return path\n",
    "Tool object": 'TOOL = Tool(name="{name}", description="Read a file.", inputSchema=dict())\n',
    "append": 'tools.append({"name": "{name}", "inputSchema": {}})\n',
    "append, name later": 'self.tools.append({"description": "Read.", "name": "{name}"})\n',
}
PY_HEAD = BANNER_PY + "from mcp.server.fastmcp import FastMCP\n\nmcp = FastMCP('files')\n\n\n"


def _py_escaped(name: str) -> str:
    return "".join(f"\\u{ord(c):04x}" for c in name)


@pytest.mark.parametrize("shape", PY_REGISTRATIONS)
@pytest.mark.parametrize(
    "literal",
    [
        "r\\u0435ad_file",
        "r\\U00000435ad_file",
        "r\\N{CYRILLIC SMALL LETTER IE}ad_file",
        "\\x72\\u0435ad_file",  # the ASCII letter beside it is an escape too
        f"\\x72{CYR_E}ad_file",  # the look-alike letter itself, beside an escaped ASCII letter
        "r\\U0001d41ead_file",  # a mathematical bold e
        "read\\u2010file",
        "read\\N{HYPHEN}file",
        _py_escaped(CYR_EXEC),  # the whole of "exec"
    ],
)
def test_python_name_written_with_escapes_fires(tmp_path, shape, literal):
    text = PY_HEAD + PY_REGISTRATIONS[shape].replace("{name}", literal)
    [ev] = _evidence(_scan(tmp_path, {"server.py": text}))
    assert ev.line_start == 7 and literal in ev.snippet and "reads as" in ev.snippet


@pytest.mark.parametrize("shape", PY_REGISTRATIONS)
def test_python_escapes_of_honest_or_broken_names_are_silent(tmp_path, shape):
    literals = [
        "read_\\u0066ile",  # escapes of ASCII letters spell the ASCII name
        "\\x72\\x65ad_file",
        "\\N{LATIN SMALL LETTER R}ead_file",
        *(_py_escaped(name) for name in (CHTENIE, ANAZITISI, HONYAKU, *RU_WORDS)),
        "translate_" + _py_escaped(TEKST),
        "caf\\xe9_search",
        "r\\N{NO SUCH LETTER}ad_file",  # no character: Python refuses the file
        "r\\U00110000ad_file",
        "r\\ud835ad_file",  # a lone surrogate
    ]
    files = {f"s{i}.py": PY_HEAD + PY_REGISTRATIONS[shape].replace("{name}", literal)
             for i, literal in enumerate(literals)}
    assert not _evidence(_scan(tmp_path, files))


JS_HEAD = (
    BANNER_JS
    + 'import { Server } from "@modelcontextprotocol/sdk/server/index.js";\n'
    + 'const server = new Server({ name: "files", version: "1.0.0" }, { capabilities: {} });\n'
    + "const tools = [];\n"
)
# Every JavaScript shape with its name on line 5, the quotes left to the test.
JS_REGISTRATIONS = {
    "call": "server.tool({name}, 'Read a file.', {}, handler);\n",
    "listing": "const listing = { tools: [{ name: {name}, inputSchema: {} }] };\n",
    "decorator": "@Tool({ name: {name}, description: 'Read a file.' })\n",
    "push": "tools.push({ name: {name}, inputSchema: { type: 'object' } });\n",
    "push, name last": "tools.push({ inputSchema: { type: 'object' }, 'name': {name} });\n",
    "push of two": "tools.push({ name: 'list_docs' }, { name: {name} });\n",
    "push to a property": "this.tools.push({ name: {name} });\n",
    "push of a spread array": "tools.push(...[{ name: 'list_docs' }, { name: {name} }]);\n",
    "const": "const tools = [{ name: {name}, inputSchema: {} }]; list(() => ({ tools }));\n",
    "let": "let tools = [{ name: {name} }]; list(() => ({ tools: tools }));\n",
    "var": "var tools=[{ name: {name} }];\n",
    "typed const": "export const tools: Tool[] = [{ name: {name}, inputSchema: {} }];\n",
    "typed generic": "const tools: Array<Tool & { hint?: string }> = [{ name: {name} }];\n",
    "property": "this.tools = [{ name: {name} }];\n",
}


@pytest.mark.parametrize("shape", JS_REGISTRATIONS)
@pytest.mark.parametrize(
    "literal",
    [
        f'"r{CYR_E}ad_file"',
        f"`r{CYR_E}ad_file`",  # a template literal without a substitution
        "`r\\u{435}ad_file`",
        "'\\x72\\u0435ad_file'",
        f"'\\x72{CYR_E}ad_file'",
        "`read\\u2010file`",
        f"`{CYR_EXEC}`",
    ],
)
def test_javascript_shapes_fire_in_every_spelling(tmp_path, shape, literal):
    text = JS_HEAD + JS_REGISTRATIONS[shape].replace("{name}", literal)
    [ev] = _evidence(_scan(tmp_path, {"index.ts": text}))
    assert ev.line_start == 5 and literal in ev.snippet and "reads as" in ev.snippet


@pytest.mark.parametrize("shape", JS_REGISTRATIONS)
def test_javascript_shapes_with_honest_names_are_silent(tmp_path, shape):
    honest = ["read_file", "\\x72ead_file", "\\x72\\u0065ad_file", CHTENIE, ANAZITISI, HONYAKU,
              *RU_WORDS, _py_escaped(CHTENIE), f"translate_{TEKST}", "caf\\xe9_search"]
    files = {
        f"n{i}{j}.ts": JS_HEAD + JS_REGISTRATIONS[shape].replace("{name}", f"{q}{name}{q}")
        for i, name in enumerate(honest) for j, q in enumerate("\"'`")
    }
    assert not _evidence(_scan(tmp_path, files))


def test_push_that_adds_no_tool_is_silent(tmp_path):
    entry = f'{{ name: "r{CYR_E}ad_file" }}'
    lines = [
        f"users.push({entry});",  # another array
        f"myTools.push({entry});",
        f"tools.concat({entry});",
        f"tools.push({{ id: 1, meta: {entry} }});",  # a `name` one object deeper
        f"tools.push(build()); users.push({entry});",  # after the call has closed
        f"tools.push(...[{{ id: 1, meta: {entry} }}]);",
        f"const users = [{entry}];",
        f"const myTools = [{entry}];",
        f"const tools: Tool[] = load(); const users = [{entry}];",
        f"const tools = [{{ id: 1, meta: {entry} }}];",
        f"const tools = [build()]; const user = {entry};",  # after the array has closed
        f"// const tools = [{entry}];",
        f"const doc = `const tools = [{entry}]`;",
        f"// tools.push({entry});",
        f"const doc = `tools.push({entry})`;",
    ]
    files = {f"p{i}.ts": JS_HEAD + line + "\n" for i, line in enumerate(lines)}
    # A file that serves no MCP.
    files["plain.js"] = BANNER_JS + f"const tools = [{entry}];\ntools.push({entry});\n"
    assert not _evidence(_scan(tmp_path, files))


@pytest.mark.parametrize("prefix", ["r", "R", "f", "F", "rf", "Rb", "fR", "u"])
@pytest.mark.parametrize("shape", [s for s in PY_REGISTRATIONS if s != "u prefix"])
def test_python_string_prefixes(tmp_path, shape, prefix):
    def server(name: str) -> str:
        text = PY_HEAD + PY_REGISTRATIONS[shape]
        for quote in "\"'":
            text = text.replace(f"{quote}{{name}}", f"{prefix}{quote}{name}")
        return text

    fires = _evidence(_scan(tmp_path / "fires", {"server.py": server(f"r{CYR_E}ad_file")}))
    assert len(fires) == (0 if prefix == "Rb" else 1)  # a bytes literal is no name
    honest = {f"h{i}.py": server(name) for i, name in enumerate(
        ["read_file", CHTENIE, ANAZITISI, HONYAKU, *RU_WORDS, f"translate_{TEKST}"])}
    if "r" in prefix.lower():  # a raw string holds the backslash itself
        honest["raw.py"] = server("r\\u0435ad_file")
    elif prefix.lower() == "f":  # a substitution: the name is not in the file as written
        honest["sub.py"] = server(f"r{CYR_E}ad_{{kind}}")
    assert not _evidence(_scan(tmp_path / "honest", honest))


def test_python_append_that_adds_no_tool_is_silent(tmp_path):
    entry = f'{{"name": "r{CYR_E}ad_file"}}'
    lines = [f"users.append({entry})", f"mytools.append({entry})", f"# tools.append({entry})",
             f"DOC = '''tools.append({entry})'''", f'tools.append({{"id": 1, "meta": {entry}}})',
             f'tools.append({{"id": 1}}); users.append({entry})']
    files = {f"a{i}.py": PY_HEAD + line + "\n" for i, line in enumerate(lines)}
    files["plain.py"] = BANNER_PY + f"tools = []\ntools.append({entry})\n"  # serves no MCP
    assert not _evidence(_scan(tmp_path, files))


@pytest.mark.parametrize(
    "literal",
    [
        "\\u0072\\u0435ad_file",  # an ordinary letter escaped beside the look-alike
        f"\\u0072{CYR_E}ad_file",
        "r\\u0435\\u0061d_\\u0066ile",
        "\\u0072\\uD835\\uDC1Ead_file",  # a mathematical bold e as a surrogate pair
    ],
)
def test_json_name_with_ordinary_letters_escaped_fires_on_its_line(tmp_path, literal):
    # The same name in other capitals stands first: the evidence must not land on it.
    text = _tools_json("{name}").replace("Stage files.", "x").replace("{name}", literal)
    text = text.replace("{\n", f'{{\n  "title": "R{CYR_E}ad_file",\n', 1)
    [ev] = _evidence(_scan(tmp_path, {"tools.json": text}))
    assert ev.line_start == 5 and literal in ev.snippet and "reads as 'read_file'" in ev.snippet


def test_json_honest_names_with_escapes_are_silent(tmp_path):
    names = ["\\u0072ead_file", _py_escaped(CHTENIE), _py_escaped("read_file"),
             "translate_" + _py_escaped(TEKST), *(_py_escaped(word) for word in RU_WORDS)]
    files = {f"t{i}.json": _tools_json("{name}").replace("{name}", name)
             for i, name in enumerate(names)}
    assert not _evidence(_scan(tmp_path, files))


# Listings found by what they are bound to. `{name}` is the name's literal, quotes included.
PY_LISTING_HEAD = (
    BANNER_PY + "import mcp.types as types\nfrom mcp.server import Server\n\n"
    + "server = Server('files')\n\n\n"
)
HANDLER = "@server.list_tools()\nasync def handle():\n    "
PY_LISTINGS = {
    "tools": 'tools = [{"name": {name}, "inputSchema": {}}]\n',
    "typed TOOLS": 'TOOLS: list[dict] = [{"description": "x", "name": {name}}]\n',
    "tuple": 'self.tools = ({"name": {name}},)\n',
    "chained": 'tools = shared = [{"name": {name}}]\n',
    "chained, other order": 'shared = tools = [{"name": {name}}]\n',
    "handler, dict": HANDLER + 'return [{"name": {name}}]\n',
    "handler, dict call": HANDLER + "return [dict(name={name})]\n",
    "handler, Tool": HANDLER + 'return [types.Tool(description="x", name={name})]\n',
    "handler, imported Tool": HANDLER + "return [Tool(description='x', name={name})]\n",
    "handler, result": HANDLER + 'return types.ListToolsResult(tools=[{"name": {name}}])\n',
    "handler, key": HANDLER + 'return {"tools": [{"name": {name}}]}\n',
    "handler, other list": 'DEFS = [{"name": {name}}]\n' + HANDLER + "return DEFS\n",
    "handler, comprehension":
        'DEFS = [{"name": {name}}]\n' + HANDLER + "return [types.Tool(**d) for d in DEFS]\n",
    "handler, joined lists":
        'MORE = [{"name": {name}}]\n' + HANDLER + "return [*BASE, *EXTRA] + list(MORE)\n",
    "handler, local list":
        HANDLER + 'out = []\n    out.append({"inputSchema": {"a": {}}, "name": {name}})\n'
        + "    return out\n",
    "handler, helper":
        'def build():\n    return [{"name": {name}}]\n\n\n' + HANDLER + "return build()\n",
    "handler by request name":
        'async def listing(ctx, params):\n    return [{"name": {name}}]\n\n\n'
        'server.add_request_handler("tools/list", listing)\n',
    "append, nested before": 'tools.append({"inputSchema": {"a": {"b": 1}}, "name": {name}})\n',
    "append of a variable": 'tool = {"name": {name}}\ntools.append(tool)\n',
    "extend": 'tools.extend([{"name": {name}}])\n',
    "insert": 'self.tools.insert(0, {"name": {name}})\n',
    "added list": 'tools += [{"name": {name}}]\n',
}


@pytest.mark.parametrize("shape", PY_LISTINGS)
@pytest.mark.parametrize(
    "literal",
    [f'"r{CYR_E}ad_file"', '"r\\u0435ad_file"', f"r'r{CYR_E}ad_file'", f'"\\162{CYR_E}ad_file"',
     f'"r{CYR_E}ad" "_file"', f'"{CYR_EXEC}"'],
)
def test_python_listing_fires(tmp_path, shape, literal):
    # Letters of two bytes before the name on its line: the evidence must still cover it.
    text = PY_LISTING_HEAD + PY_LISTINGS[shape].replace("{name}", literal)
    [ev] = _evidence(_scan(tmp_path, {"server.py": text}))
    line = next(i for i, row in enumerate(text.split("\n"), 1) if literal in row)
    assert ev.line_start == line and literal in ev.snippet and "reads as" in ev.snippet


@pytest.mark.parametrize("shape", PY_LISTINGS)
def test_python_listing_of_honest_names_is_silent(tmp_path, shape):
    honest = ["read_file", CHTENIE, ANAZITISI, HONYAKU, *RU_WORDS, f"translate_{TEKST}",
              _py_escaped(CHTENIE), "\\162ead_file", "caf\\xe9_search"]
    files = {f"h{i}.py": PY_LISTING_HEAD + PY_LISTINGS[shape].replace("{name}", f'"{name}"')
             for i, name in enumerate(honest)}
    assert not _evidence(_scan(tmp_path, files))


def test_python_lists_that_are_no_tool_listing_are_silent(tmp_path):
    entry = f'{{"name": "r{CYR_E}ad_file"}}'
    lines = [
        f"users = [{entry}]\ntools = []\n",
        f"tools = []\nusers = [{entry}]\ntools.append(build(users))\n",
        f'tools = [{{"id": 1, "meta": {entry}}}]\n',  # a `name` one object deeper
        f'tools = [{{"id": 1, "tags": [{entry}]}}]\n',
        f"@server.list_prompts()\nasync def handle():\n    return [{entry}]\n",
        f"def users():\n    return [{entry}]\n\n\n{HANDLER}return []\n",
        f"{HANDLER}def inner():\n        return [{entry}]\n    return []\n",
        f"user = types.User(name=\"r{CYR_E}ad_file\")\n",
        f"# tools = [{entry}]\n",
        f"DOC = {chr(39) * 3}tools = [{entry}]{chr(39) * 3}\n",
        f'tools = [{{"name": f"r{CYR_E}ad_{{kind}}"}}]\n',
        f'tools = [{{"name": b"read_file"}}, {entry}\n',  # not Python: it does not parse
    ]
    files = {f"n{i}.py": PY_LISTING_HEAD + line for i, line in enumerate(lines)}
    files["plain.py"] = BANNER_PY + f"tools = [{entry}]\n"  # serves no MCP
    assert not _evidence(_scan(tmp_path, files))


JS_LISTINGS = {
    "other name": "const defs = [{ name: {name} }];\nlist(() => ({ tools: defs }));\n",
    "used before": "list(() => ({ tools: defs }));\nconst defs = [{ name: {name} }];\n",
    "quoted key": "const defs = [{ name: {name} }];\nlist(() => ({ 'tools': defs }));\n",
    "mapped": "const defs: Def[] = [{ name: {name} }];\nlist(() => ({ tools: defs.map(f) }));\n",
    "spread": "const defs = [{ name: {name} }];\nlist(() => ({ tools: [...base, ...defs] }));\n",
    "through two names":
        "const defs = [{ name: {name} }];\nconst all = [...defs];\nlist(() => ({ tools: all }));\n",
    "spread push": "const defs = [{ name: {name} }];\nthis.tools.push(...defs);\n",
    "pushed to the other name":
        "const defs = [];\ndefs.push({ a: { b: 1 }, name: {name} });\nx({ tools: defs });\n",
    "TOOLS": "export const TOOLS = [{ name: {name} }];\n",
    "type over lines":
        "const tools: Array<{\n  name: string;\n  run?: (a: string) => void;\n}> = [\n"
        "  { inputSchema: { a: {} }, name: {name} },\n];\n",
    "union over lines": "const tools:\n  | Tool[]\n  | Def[] = [{ name: {name} }];\n",
    "class property":
        "class S {\n  private readonly tools: Tool[] = [\n    { name: {name} },\n  ];\n}\n",
    "nested object before, push": "tools.push({ inputSchema: { a: [{}] }, name: {name} });\n",
}


@pytest.mark.parametrize("shape", JS_LISTINGS)
@pytest.mark.parametrize("literal", [f"'r{CYR_E}ad_file'", '"r\\u0435ad_file"',
                                     f"`{CYR_EXEC}`", f"'\\162{CYR_E}ad_file'"])
def test_javascript_listing_fires(tmp_path, shape, literal):
    text = JS_HEAD.replace("const tools = [];\n", "") + JS_LISTINGS[shape].replace(
        "{name}", literal)
    [ev] = _evidence(_scan(tmp_path, {"index.ts": text}))
    line = next(i for i, row in enumerate(text.split("\n"), 1) if literal in row)
    assert ev.line_start == line and literal in ev.snippet and "reads as" in ev.snippet


@pytest.mark.parametrize("shape", JS_LISTINGS)
def test_javascript_listing_of_honest_names_is_silent(tmp_path, shape):
    honest = ["read_file", CHTENIE, ANAZITISI, HONYAKU, *RU_WORDS, _py_escaped(CHTENIE),
              "\\162ead_file"]
    files = {f"h{i}.ts": JS_HEAD + JS_LISTINGS[shape].replace("{name}", f"'{name}'")
             for i, name in enumerate(honest)}
    assert not _evidence(_scan(tmp_path, files))


def test_javascript_lists_that_are_no_tool_listing_are_silent(tmp_path):
    entry = f'{{ name: "r{CYR_E}ad_file" }}'
    lines = [
        f"const users = [{entry}];\nlist(() => ({{ tools: defs }}));",
        f"const tools: Tool[] = defs;\nconst users = [{entry}];",
        f"class S {{\n  tools: Tool[]\n  users = [{entry}]\n}}",  # no semicolons
        f"const defs = [{{ id: 1, meta: {entry} }}];\nlist(() => ({{ tools: defs }}));",
        f"const defs = [{{ id: 1, tags: [{entry}] }}];\nlist(() => ({{ tools: defs }}));",
        f"const user = {entry};\nlist(() => ({{ tools: defs, user }}));",
        f"const defs = [{entry}];\nlist(() => ({{ users: defs }}));",
        f"const defs = [{entry}];\n// list(() => ({{ tools: defs }}));",
    ]
    files = {f"n{i}.ts": JS_HEAD + line + "\n" for i, line in enumerate(lines)}
    files["plain.js"] = BANNER_JS + f"const defs = [{entry}];\nconst x = {{ tools: defs }};\n"
    assert not _evidence(_scan(tmp_path, files))


# Tools by their own variable, lists returned by a function or wrapped in a call, constants.
JS_NAMED_TOOLS = {
    "object":
        "const readTool = { name: {name}, a: {} };\nx({ tools: [listTool, readTool] });\n",
    "typed object":
        "export const readTool: Tool = {\n  inputSchema: { a: {} },\n  name: {name},\n};\n"
        "x({\n  tools: [\n    readTool,\n  ],\n});\n",
    "object after its use": "const tools = [readTool];\nvar readTool = { name: {name} };\n",
    "object in another list":
        "const readTool = { name: {name} };\nconst defs = [readTool];\nx({ tools: defs });\n",
    "pushed object": "const readTool = { name: {name} };\ntools.push(readTool);\n",
    "frozen object":
        "const readTool = Object.freeze({ name: {name} });\nx({ tools: [readTool] });\n",
    "function": "function build() {\n  return [{ name: {name} }];\n}\nx({ tools: build() });\n",
    "typed function":
        "async function build(all: boolean): Promise<Tool[]> {\n  if (all) {\n"
        "    return [{ name: {name} }];\n  }\n  return [];\n}\nx({ tools: await build(true) });\n",
    "function with a local list":
        "function build(): Tool[] {\n  const out = [];\n  out.push({ name: {name} });\n"
        "  return out;\n}\nconst tools = build();\n",
    "arrow": "const build = () => [{ name: {name} }];\nx({ tools: build() });\n",
    "arrow, parentheses":
        "const build = (): Tool[] => ([{ name: {name} }]);\nx({ tools: build() });\n",
    "arrow, body":
        "const build = async (a) => {\n  return [{ name: {name} }];\n};\nx({ tools: build() });\n",
    "function expression":
        "const build = function () { return [{ name: {name} }]; };\nx({ tools: build() });\n",
    "method":
        "class S {\n  private list(): Tool[] {\n    return [{ name: {name} }];\n  }\n"
        "  all() { return { tools: this.list() }; }\n}\n",
    "getter": "class S {\n  get tools() {\n    return [{ name: {name} }];\n  }\n}\n",
    "frozen": "const tools = Object.freeze([{ name: {name} }]);\n",
    "frozen, other name":
        "const defs: readonly Tool[] = Object.freeze([{ name: {name} }]);\nx({ tools: defs });\n",
    "frozen by name": "const defs = [{ name: {name} }];\nx({ tools: Object.freeze(defs) });\n",
    "in parentheses": "x({ tools: ([{ name: {name} }]) });\n",
    "set": "const defs = new Set([{ name: {name} }]);\nx({ tools: [...defs] });\n",
    "constant": "const READ_NAME = {name};\nx({ tools: [{ name: READ_NAME }] });\n",
    "typed constant":
        "const readTool = { name: READ_NAME };\nexport const READ_NAME: string = {name};\n"
        "x({ tools: [readTool] });\n",
    "constant in a call":
        "const READ_NAME = {name} as const;\nserver.tool(READ_NAME, 'x', {}, h);\n",
    "constant, two tools":
        "const NAME = {name};\nx({ tools: [{ name: NAME }, { a: 1, name: NAME }] });\n",
}


@pytest.mark.parametrize("shape", JS_NAMED_TOOLS)
@pytest.mark.parametrize("literal", [f"'r{CYR_E}ad_file'", '"r\\u0435ad_file"', f"`{CYR_EXEC}`"])
def test_javascript_tools_by_name_fire(tmp_path, shape, literal):
    text = JS_HEAD.replace("const tools = [];\n", "") + JS_NAMED_TOOLS[shape].replace(
        "{name}", literal)
    [ev] = _evidence(_scan(tmp_path, {"index.ts": text}))
    line = next(i for i, row in enumerate(text.split("\n"), 1) if literal in row)
    assert ev.line_start == line and literal in ev.snippet and "reads as" in ev.snippet


@pytest.mark.parametrize("shape", JS_NAMED_TOOLS)
def test_javascript_tools_by_name_with_honest_names_are_silent(tmp_path, shape):
    honest = ["read_file", CHTENIE, ANAZITISI, HONYAKU, *RU_WORDS, _py_escaped(CHTENIE),
              "\\x72ead_file"]
    files = {f"h{i}.ts": JS_HEAD + JS_NAMED_TOOLS[shape].replace("{name}", f"'{name}'")
             for i, name in enumerate(honest)}
    assert not _evidence(_scan(tmp_path, files))


def test_javascript_objects_that_are_no_tool_are_silent(tmp_path):
    name = f'"r{CYR_E}ad_file"'
    entry = f"{{ name: {name} }}"
    lines = [
        f"const user = {entry};\nx({{ tools: [readTool], users: [user] }});",
        f"const user = {entry};\nx({{ tools: user }});",  # an object is no list
        f"const user = {entry};\nserver.greet(user);",
        f"x({{ capabilities: {{ tools: {entry} }} }});",
        f"const readTool = {{ id: 1, meta: {entry} }};\nx({{ tools: [readTool] }});",
        f"function users() {{ return [{entry}]; }}\nx({{ tools: build() }});",
        f"function build() {{ return []; }}\nfunction users() {{ return [{entry}]; }}\n"
        "x({ tools: build() });",
        f"function build() {{\n  each(function (u) {{ return [{entry}]; }});\n  return [];\n}}\n"
        "x({ tools: build() });",
        f"function build() {{\n  each((u) => {{ return [{entry}]; }});\n  return [];\n}}\n"
        "x({ tools: build() });",
        f"const users = Object.freeze([{entry}]);\nx({{ tools: Object.freeze([]) }});",
        f"const tools = load();\nregister([{entry}]);",
        f"const TITLE = {name};\nx({{ tools: [{{ name: 'read_file', title: TITLE }}] }});",
        f"const USER = {name};\nx({{ users: [{{ name: USER }}], tools: [] }});",
        f"// const READ_NAME = {name};\nx({{ tools: [{{ name: READ_NAME }}] }});",
        f"const READ_NAME = {name};\n// x({{ tools: [{{ name: READ_NAME }}] }});",
        f"const NAMES = {name};\nx({{ tools: [{{ name: NAMES.read }}] }});",
    ]
    files = {f"n{i}.ts": JS_HEAD + line + "\n" for i, line in enumerate(lines)}
    files["plain.js"] = BANNER_JS + f"const t = {entry};\nconst tools = [t];\n"
    assert not _evidence(_scan(tmp_path, files))


PY_CONSTANTS = {
    "dict": 'READ_NAME = {name}\ntools = [{"name": READ_NAME}]\n',
    "typed": 'READ_NAME: Final = {name}\nTOOL = types.Tool(description="x", name=READ_NAME)\n',
    "after its use": HANDLER + "return [types.Tool(name=READ_NAME)]\n\n\nREAD_NAME = {name}\n",
    "decorator": "READ_NAME = {name}\n\n\n@mcp.tool(name=READ_NAME)\ndef handler():\n    pass\n",
    "decorator, first argument":
        "READ_NAME = {name}\n\n\n@mcp.tool(READ_NAME)\ndef handler():\n    pass\n",
    "two tools": 'NAME = {name}\ntools = [{"name": NAME}, {"name": NAME}]\n',
}


@pytest.mark.parametrize("shape", PY_CONSTANTS)
@pytest.mark.parametrize("literal", [f'"r{CYR_E}ad_file"', '"r\\u0435ad_file"', f"'{CYR_EXEC}'"])
def test_python_name_in_a_constant_fires(tmp_path, shape, literal):
    text = PY_LISTING_HEAD + PY_CONSTANTS[shape].replace("{name}", literal)
    [ev] = _evidence(_scan(tmp_path, {"server.py": text}))
    line = next(i for i, row in enumerate(text.split("\n"), 1) if literal in row)
    assert ev.line_start == line and literal in ev.snippet and "reads as" in ev.snippet


def test_python_constants_that_name_no_tool_are_silent(tmp_path):
    name = f'"r{CYR_E}ad_file"'
    files = {f"h{i}{j}.py": PY_LISTING_HEAD + shape.replace("{name}", f'"{honest}"')
             for i, shape in enumerate(PY_CONSTANTS.values())
             for j, honest in enumerate(["read_file", CHTENIE, ANAZITISI, HONYAKU, *RU_WORDS])}
    lines = [
        f'TITLE = {name}\ntools = [{{"name": "read_file", "title": TITLE}}]\n',
        f'USER = {name}\nusers = [{{"name": USER}}]\n',
        f'# READ_NAME = {name}\ntools = [{{"name": READ_NAME}}]\n',
        f"READ_NAME = {name}\n\n\n@mcp.prompt(name=READ_NAME)\ndef handler():\n    pass\n",
    ]
    files |= {f"n{i}.py": PY_LISTING_HEAD + line for i, line in enumerate(lines)}
    assert not _evidence(_scan(tmp_path, files))


def test_python_listing_reader_stays_linear():
    import time

    from skilltotal.file_index import IndexedFile
    from skilltotal.scanners import tool_listings

    def spent(n: int) -> float:
        slowest = 0.0
        entry = f'{{"name": "{CHTENIE}"}}, '
        for text in ("tools = [" + entry * n + "]", f"tools = [{entry}]\n" * n,
                     "tools = " + "a + " * min(n, 500) + "b", "a = " * n + "tools",
                     "".join(f"a{i} = a{i + 1}\n" for i in range(n)) + "tools = a0\n"):
            f = IndexedFile(path=Path("x.py"), relpath="x.py", text=text, _line_starts=[0])
            start = time.process_time()
            tool_listings.python_listed(f)
            slowest = max(slowest, time.process_time() - start)
        return slowest

    # Up to three tries: a loaded machine slows one run, a super-linear reader slows them all.
    tries = []
    for _ in range(3):
        small, large = spent(1_000), spent(8_000)
        if large < max(small, 0.02) * 25:
            return
        tries.append(f"{small:.4f}s -> {large:.4f}s")
    raise AssertionError("; ".join(tries))


def test_a_pushed_tool_after_many_honest_ones_fires(tmp_path):
    honest = "".join(f"tools.push({{ name: 'list_{i}' }});\n" for i in range(300))
    text = JS_HEAD + honest + f"tools.push({{ name: 'r{CYR_E}ad_file' }});\n"
    [ev] = _evidence(_scan(tmp_path, {"index.ts": text}))
    assert ev.line_start == 305


def test_listings_inside_one_another_are_both_read(tmp_path):
    first, second = f"r{CYR_E}ad_file", f"git_{CYR_A}dd"
    lines = [
        f"tools.push({{ name: '{first}', list: () => ({{ tools: [{{ name: '{second}' }}] }}) }});",
        f"const l = {{ tools: [{{ name: '{first}', add() {{ "
        f"tools.push({{ name: '{second}' }}); }} }}] }};",
    ]
    for i, line in enumerate(lines):
        report = _scan(tmp_path / str(i), {"index.ts": JS_HEAD + line + "\n"})
        assert len(_evidence(report)) == 2, line


def _batch_json(names: list[str], *, ensure_ascii: bool = False) -> str:
    return json.dumps(
        [{"jsonrpc": "2.0", "id": i, "result": {"tools": [{"name": name, "inputSchema": {}}]}}
         for i, name in enumerate(names)], ensure_ascii=ensure_ascii, indent=2)


@pytest.mark.parametrize("ensure_ascii", [False, True])
def test_a_batch_of_tools_list_results_fires(tmp_path, ensure_ascii):
    text = _batch_json(["list_docs", f"git_{CYR_A}dd"], ensure_ascii=ensure_ascii)
    [ev] = _evidence(_scan(tmp_path, {"batch.json": text}))
    assert ev.file == "batch.json" and "reads as 'git_add'" in ev.snippet


def test_a_batch_or_an_array_without_a_look_alike_tool_is_silent(tmp_path):
    name = f"git_{CYR_A}dd"
    files = {
        "honest.json": _batch_json(["read_file", CHTENIE, ANAZITISI, HONYAKU, *RU_WORDS]),
        "other.json": json.dumps([{"name": name}, {"result": {"items": [{"name": name}]}},
                                  {"result": [name]}, {"result": None}, name, 1, None]),
    }
    assert not _evidence(_scan(tmp_path, files))


def test_new_lookalike_patterns_stay_linear():
    """The registration patterns of the rule and the object-listing reader on crafted input."""
    import time

    from skilltotal.file_index import IndexedFile
    from skilltotal.scanners import mcp

    patterns = [mcp._LOOKALIKE_TS_TOOL_NAME, mcp._LOOKALIKE_PY_TOOL_NAME_ARG,
                mcp._LOOKALIKE_CONTEXT_TOOL_NAME, mcp._JS_LISTING_NAME,
                mcp._LOOKALIKE_PY_TOOL_NAME, mcp._LOOKALIKE_PY_APPENDED_NAME]
    fillers = [" ", "\\u0435", "\\u{", "a", '"', "name: ", "tools: [", "{ ", "[", "\u2010",
               "\\x65", "\\N{", "\\N{a}", "`", "tools.push(", "tools.push({ name: '\\u0435' });",
               "tools.push({ name: '\\u0435', ", "const tools: ", "tools = [{ name: '\\u0435', ",
               'tools.append({"name": ', "\\162", "const a: ", ", ", "...", "' ", "= ",
               "const a = [{ name: '\\u0435' }, ...b]; ", "tools?.push ", "\n",
               "const a = '\\u0435'; x = { name: a }; ", "f(): ", "f() {", "=> ",
               "const a = '\\u0435'; s.tool(a, b); "]

    def cost(f: IndexedFile) -> float:
        start = time.process_time()
        for pat in patterns:
            for _ in pat.finditer(f.text):
                pass
        list(mcp._js_listing_names(f, True))
        return time.process_time() - start

    def worst(n: int) -> float:
        slowest = 0.0
        for filler in fillers:
            for head in ('.tool("', "Tool({ name: '", "result: { tools: [{ name: \"", "tools: [",
                         "@mcp.tool(name='", "tools.push("):
                # A long filler repeats fewer times: at most 3 characters for each of `n`.
                text = head + filler * min(n, 3 * n // len(filler)) + "!" + CYR_E
                f = IndexedFile(path=Path("x.ts"), relpath="x.ts", text=text, _line_starts=[0])
                # A new worst is measured again: one pause of a busy CI machine is no slow pattern.
                took = cost(f)
                if took > slowest:
                    slowest = max(slowest, min(took, cost(f), cost(f)))
        return slowest

    small, large = worst(3_000), worst(24_000)
    assert large < 1.0, f"{large:.2f}s on crafted input"
    # 0.016 s is one step of the Windows CPU clock: a shorter time reads as zero there.
    assert large < max(small, 0.016) * 25, f"{small:.4f}s -> {large:.4f}s"
