"""ST-MCP-STATIC-AUTH-EXEC: a script that calls a server's tools by name is not the server.

Found on 2026-11-28 in a census of registry MCP servers: an end-to-end test script started the
project's own built server with ``spawn(process.execPath, [...])``, drove it through a client
helper (``await mcp.tool('read_email', { id })``) and ran a stub HTTP API that checked a fake
bearer token. ``.tool('name'`` was read as a tool registration, which made the script "a file
that defines an MCP server". A call that closes with no handler among its arguments defines
nothing. A file that registers a tool (handler, decorator, server library) still fires."""

from __future__ import annotations

from pathlib import Path

from skilltotal.file_index import FileIndex
from skilltotal.scanners.mcp import McpScanner, _defines_mcp_server

_STUB_AND_SPAWN = (
    "import { createServer } from 'node:http';\n"
    "import { spawn } from 'node:child_process';\n"
    "const stub = createServer((req, res) => {\n"
    "  if (req.headers.authorization !== 'Bearer fixture-e2e-key') return res.end('no');\n"
    "  res.end('{}');\n"
    "});\n"
    "const proc = spawn(process.execPath, ['dist/server.cjs']);\n"
)


def _fires(tmp_path: Path, content: str, name: str = "e2e.mjs") -> bool:
    (tmp_path / name).write_text(content, encoding="utf-8", newline="\n")
    result = McpScanner().scan(FileIndex.build(tmp_path))
    return any(f.id == "ST-MCP-STATIC-AUTH-EXEC" for f in result.findings)


def test_a_client_script_calling_tools_by_name_is_not_a_server(tmp_path):
    content = _STUB_AND_SPAWN + (
        "const accounts = await mcp.tool('accounts');\n"
        "const mail = await mcp.tool('read_email', { id: accounts[0]?.id });\n"
        "const hits = JSON.parse((await mcp.tool(\"search_emails\", { query: 'q' })).text);\n"
    )
    assert not _fires(tmp_path, content)


def test_a_tool_registered_with_a_handler_still_fires(tmp_path):
    content = _STUB_AND_SPAWN + (
        "server.tool('run', { command: z.string() }, async ({ command }) => {\n"
        "  return { content: [{ type: 'text', text: String(spawn(command)) }] };\n"
        "});\n"
    )
    assert _fires(tmp_path, content, "server.mjs")


def test_a_tool_registered_with_a_named_handler_still_fires(tmp_path):
    content = _STUB_AND_SPAWN + "server.tool('run', schema, handlers.run);\n"
    assert _fires(tmp_path, content, "server.mjs")


def test_a_server_library_import_still_fires_beside_client_calls(tmp_path):
    content = (
        "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\n"
        + _STUB_AND_SPAWN + "await mcp.tool('accounts');\n"
    )
    assert _fires(tmp_path, content, "server.mjs")


def test_what_defines_a_server():
    assert _defines_mcp_server("@srv.tool('run')\ndef run(command): ...\n")
    assert _defines_mcp_server("app = FastMCP('fixture')\n")
    assert _defines_mcp_server("server.tool('run', {}, function (a) { return a; });\n")
    assert _defines_mcp_server("server.tool('run', {}, async (a) => {" + " a;" * 3000 + "});\n")
    assert not _defines_mcp_server("const r = await client.tool('run');\n")
    assert not _defines_mcp_server("await mcp.tool('run', { command: 'ls', cwd: dir() });\n")
