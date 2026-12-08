"""An MCP registry listing is recognised by its `$schema`, not only by the name `server.json`.

A repository that publishes several servers keeps one listing per server under names such as
`registry/<name>.server.json`. Each declares the registry's `server.schema.json`, and the MCP
scanner read none of them as a manifest: a server whose MCP endpoint is hand-written JSON-RPC (no
SDK call to anchor on) then came back with no MCP surface at all, as if it were not an MCP server.
A JSON file with any other `$schema`, or with the registry URL only as a value elsewhere, stays
unrecognised.
"""

from __future__ import annotations

import json
from pathlib import Path

from skilltotal.collector import detect_component
from skilltotal.engine import analyze_directory
from skilltotal.scanners.mcp import REGISTRY_SCHEMA_PREFIX

DETECTED = "ST-MCP-DETECTED"
# The registry's published schema; its host comes from the scanner, not from this fixture.
SCHEMA = REGISTRY_SCHEMA_PREFIX + "2025-12-11/server.schema.json"


def _analyze(tmp_path: Path, files: dict[str, str]):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return analyze_directory(tmp_path, detect_component(tmp_path, source=str(tmp_path)))


def _listing(schema: str) -> str:
    return json.dumps({
        "$schema": schema,
        "name": "test.example/sample",
        "description": "FIXTURE ONLY - synthetic registry listing",
        "version": "1.0.0",
        "remotes": [{"type": "streamable-http", "url": "https://mcp.example.invalid/v1/mcp"}],
    }, indent=2)


def _detected(report) -> list:
    return [f for f in report.findings if f.id == DETECTED]


def test_a_renamed_registry_listing_is_an_mcp_manifest(tmp_path):
    r = _analyze(tmp_path, {"registry/sample.server.json": _listing(SCHEMA)})
    found = _detected(r)
    assert found, [f.id for f in r.findings]
    assert {ev.file for ev in found[0].evidence} == {"registry/sample.server.json"}


def test_any_registry_schema_date_is_recognised(tmp_path):
    other = SCHEMA.replace("2025-12-11", "2025-09-29")
    r = _analyze(tmp_path, {"listings/other.json": _listing(other)})
    assert _detected(r)


def test_another_schema_is_not_a_listing(tmp_path):
    r = _analyze(tmp_path, {
        "config/app.server.json": _listing("https://schemas.example.invalid/package.json"),
        # The registry's prefix with another document is not the server schema either.
        "config/other.json": _listing(REGISTRY_SCHEMA_PREFIX + "2025-12-11/registry.schema.json"),
        # The registry URL as a value somewhere else is not the file's own schema.
        "docs/links.json": json.dumps({"see": SCHEMA, "name": "x"}),
        # A look-alike host is not the registry.
        "config/fake.json": _listing(
            SCHEMA.replace("modelcontextprotocol.io", "modelcontextprotocol.io.example.invalid")
        ),
    })
    assert not _detected(r), [ev.file for f in _detected(r) for ev in f.evidence]
