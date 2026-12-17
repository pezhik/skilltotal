"""MCP protocol 2026-07-28 (stateless, per-request `_meta`) next to the legacy initialize era.

A dual-era server: a request whose `_meta` names a protocol version is served on its own; an
`initialize` handshake still selects one of the four legacy revisions. The HTTP header helpers
are pure functions the hosted endpoint reuses; they are tested here without any web code.
"""

from __future__ import annotations

import base64
import io
import json

import skilltotal
from skilltotal.mcp_server import (
    LEGACY_PROTOCOL_VERSIONS,
    MODERN_PROTOCOL_VERSIONS,
    SUPPORTED_PROTOCOL_VERSIONS,
    TOOLS,
    check_http_headers,
    check_request_meta,
    discover_result,
    handle_message,
    serve,
    unsupported_version_error,
)

MODERN = "2026-07-28"
VERSION_KEY = "io.modelcontextprotocol/protocolVersion"
CAPABILITIES_KEY = "io.modelcontextprotocol/clientCapabilities"
SERVER_INFO_KEY = "io.modelcontextprotocol/serverInfo"


def _meta(version: str = MODERN, **extra) -> dict:
    meta = {VERSION_KEY: version, CAPABILITIES_KEY: {},
            "io.modelcontextprotocol/clientInfo": {"name": "test-client", "version": "1"}}
    meta.update(extra)
    return meta


def _modern(method: str, params: dict | None = None, *, msg_id: int = 1,
            meta: dict | None = None) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id, "method": method,
            "params": {**(params or {}), "_meta": _meta() if meta is None else meta}}


def _headers(message: dict, **extra: str) -> dict:
    headers = {"MCP-Protocol-Version": message["params"]["_meta"][VERSION_KEY],
               "Mcp-Method": message["method"]}
    headers.update(extra)
    return headers


# --- versions -----------------------------------------------------------------------------------

def test_2026_07_28_is_the_newest_supported_version_and_not_a_legacy_one():
    assert SUPPORTED_PROTOCOL_VERSIONS[0] == MODERN
    assert MODERN_PROTOCOL_VERSIONS == (MODERN,)
    assert LEGACY_PROTOCOL_VERSIONS == ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
    assert SUPPORTED_PROTOCOL_VERSIONS == MODERN_PROTOCOL_VERSIONS + LEGACY_PROTOCOL_VERSIONS


def test_initialize_never_answers_with_the_stateless_version():
    # 2026-07-28 has no initialize: a legacy handshake that names it (or anything unknown) is
    # offered the newest legacy revision, never a version whose rules have no handshake.
    for asked in (MODERN, "2099-01-01"):
        resp = handle_message({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                               "params": {"protocolVersion": asked}})
        assert resp["result"]["protocolVersion"] == LEGACY_PROTOCOL_VERSIONS[0]
        assert "resultType" not in resp["result"]


# --- server/discover ----------------------------------------------------------------------------

def test_discover_names_every_version_capabilities_and_identity():
    resp = handle_message(_modern("server/discover", msg_id="discover-1"))
    assert resp["id"] == "discover-1"
    result = resp["result"]
    assert result["resultType"] == "complete"
    assert result["supportedVersions"] == list(SUPPORTED_PROTOCOL_VERSIONS)
    assert result["capabilities"] == {"tools": {"listChanged": False}}
    info = result["_meta"][SERVER_INFO_KEY]
    assert (info["name"], info["version"]) == ("skilltotal", skilltotal.__version__)
    assert "scan_component" in result["instructions"]
    assert isinstance(result["ttlMs"], int) and result["ttlMs"] > 0
    assert result["cacheScope"] == "public"


def test_discover_result_takes_a_private_cache_scope():
    # A front end whose instructions differ per caller must not let a shared cache keep them.
    assert discover_result("hi")["cacheScope"] == "public"
    private = discover_result("per caller", cache_scope="private")
    assert private["cacheScope"] == "private" and private["instructions"] == "per caller"


def test_discover_without_a_protocol_version_is_invalid_params():
    for params in ({}, {"_meta": {}}, {"_meta": {CAPABILITIES_KEY: {}}}):
        resp = handle_message({"jsonrpc": "2.0", "id": 7, "method": "server/discover",
                               "params": params})
        assert resp["error"]["code"] == -32602
        assert VERSION_KEY in resp["error"]["message"]


def test_discover_answers_a_legacy_version_too():
    # A dual-era client may probe with any version it speaks; the answer lists them all.
    resp = handle_message(_modern("server/discover", meta=_meta("2025-11-25")))
    assert resp["result"]["supportedVersions"] == list(SUPPORTED_PROTOCOL_VERSIONS)


# --- errors -------------------------------------------------------------------------------------

def test_an_unknown_version_is_refused_with_the_supported_list():
    for method in ("server/discover", "tools/list", "tools/call"):
        resp = handle_message(_modern(method, meta=_meta("1900-01-01")))
        assert resp["error"] == {
            "code": -32022, "message": "Unsupported protocol version",
            "data": {"supported": list(SUPPORTED_PROTOCOL_VERSIONS), "requested": "1900-01-01"},
        }


def test_unsupported_version_error_is_the_spec_shape():
    assert unsupported_version_error(3, "2000-01-01") == {
        "jsonrpc": "2.0", "id": 3,
        "error": {"code": -32022, "message": "Unsupported protocol version",
                  "data": {"supported": list(SUPPORTED_PROTOCOL_VERSIONS),
                           "requested": "2000-01-01"}},
    }


def test_a_version_that_is_not_a_string_is_invalid_params():
    for bad in (20260728, None, ["2026-07-28"], {}):
        resp = handle_message(_modern("tools/list", meta={VERSION_KEY: bad, CAPABILITIES_KEY: {}}))
        assert resp["error"]["code"] == -32602


def test_a_modern_request_without_client_capabilities_is_invalid_params():
    for meta in ({VERSION_KEY: MODERN}, {VERSION_KEY: MODERN, CAPABILITIES_KEY: None},
                 {VERSION_KEY: MODERN, CAPABILITIES_KEY: []}):
        resp = handle_message(_modern("tools/list", meta=meta))
        assert resp["error"]["code"] == -32602
        assert CAPABILITIES_KEY in resp["error"]["message"]


def test_check_request_meta_passes_a_legacy_request_and_a_good_modern_one():
    assert check_request_meta({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) is None
    assert check_request_meta({"jsonrpc": "2.0", "id": 1, "method": "tools/list",
                               "params": {"_meta": {"progressToken": 5}}}) is None
    assert check_request_meta(_modern("tools/list")) is None
    assert check_request_meta(_modern("tools/list", meta=_meta("1.0")))["error"]["code"] == -32022


def test_handshake_methods_do_not_exist_in_the_stateless_version():
    for method in ("initialize", "ping", "bogus/method"):
        resp = handle_message(_modern(method, {"protocolVersion": "2025-11-25"}))
        assert resp["error"]["code"] == -32601


# --- results ------------------------------------------------------------------------------------

def test_tools_list_carries_result_type_cache_hints_and_server_info():
    result = handle_message(_modern("tools/list"))["result"]
    assert result["tools"] == TOOLS
    assert result["resultType"] == "complete"
    assert isinstance(result["ttlMs"], int) and result["ttlMs"] > 0
    assert result["cacheScope"] == "public"
    assert result["_meta"][SERVER_INFO_KEY]["name"] == "skilltotal"


def test_tools_call_results_are_complete_whether_the_tool_worked_or_not():
    ok = handle_message(_modern("tools/call", {"name": "list_rules",
                                               "arguments": {"ids": ["ST-SHELL-PY"]}}))["result"]
    assert ok["resultType"] == "complete" and ok["isError"] is False
    assert json.loads(ok["content"][0]["text"])[0]["id"] == "ST-SHELL-PY"
    assert ok["_meta"][SERVER_INFO_KEY]["name"] == "skilltotal"
    assert "ttlMs" not in ok
    refused = handle_message(_modern("tools/call", {"name": "scan_component",
                                                    "arguments": {}}))["result"]
    assert refused["resultType"] == "complete" and refused["isError"] is True


def test_an_unknown_tool_is_still_a_protocol_error():
    resp = handle_message(_modern("tools/call", {"name": "nope", "arguments": {}}))
    assert resp["error"]["code"] == -32602 and "result" not in resp


def test_a_legacy_version_named_in_meta_is_served_under_that_revision():
    # No initialize needed (this server never kept handshake state), and the result has the
    # legacy shape: no resultType, no cache hints.
    resp = handle_message(_modern("tools/list", meta=_meta("2025-11-25")))
    assert resp["result"] == {"tools": TOOLS}
    pong = handle_message(_modern("ping", meta={VERSION_KEY: "2025-06-18"}))
    assert pong["result"] == {}


def test_legacy_requests_are_answered_exactly_as_before():
    assert handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"] == {
        "tools": TOOLS}
    assert handle_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})["result"] == {}
    progress = handle_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list",
                               "params": {"_meta": {"progressToken": "p1"}}})
    assert progress["result"] == {"tools": TOOLS}
    hello = handle_message({"jsonrpc": "2.0", "id": 4, "method": "initialize",
                            "params": {"protocolVersion": "2025-11-25"}})
    assert set(hello["result"]) == {"protocolVersion", "capabilities", "serverInfo",
                                    "instructions"}


def test_a_modern_notification_gets_no_answer():
    message = _modern("notifications/cancelled", {"requestId": 9})
    del message["id"]
    assert handle_message(message) is None


def test_the_stdio_loop_serves_both_eras_side_by_side():
    lines = [
        json.dumps(_modern("server/discover", msg_id=1)),
        json.dumps(_modern("tools/call", {"name": "list_rules", "arguments": {"ids": ["X"]}},
                           msg_id=2)),
        json.dumps({"jsonrpc": "2.0", "id": 3, "method": "initialize",
                    "params": {"protocolVersion": "2025-06-18"}}),
        json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                    "params": {"name": "list_rules", "arguments": {"ids": ["X"]}}}),
    ]
    out = io.StringIO()
    serve([line + "\n" for line in lines], out)
    answers = {m["id"]: m for m in map(json.loads, out.getvalue().splitlines())}
    assert answers[1]["result"]["supportedVersions"][0] == MODERN
    assert answers[2]["result"]["resultType"] == "complete"
    assert answers[3]["result"]["protocolVersion"] == "2025-06-18"
    assert "resultType" not in answers[4]["result"]


# --- HTTP header checks (for the hosted endpoint) -----------------------------------------------

def test_matching_headers_pass_in_any_letter_case():
    message = _modern("tools/call", {"name": "list_rules", "arguments": {}})
    assert check_http_headers(message, _headers(message, **{"Mcp-Name": "list_rules"})) is None
    lower = {"mcp-protocol-version": MODERN, "mcp-method": "tools/call", "mcp-name": "list_rules"}
    assert check_http_headers(message, lower) is None


def _mismatch(message: dict, headers: dict) -> str:
    resp = check_http_headers(message, headers)
    assert resp is not None, headers
    assert resp["id"] == message.get("id")
    assert resp["error"]["code"] == -32020
    return resp["error"]["message"]


def test_a_missing_or_different_protocol_version_header_is_a_mismatch():
    message = _modern("tools/list")
    assert "MCP-Protocol-Version" in _mismatch(message, {"Mcp-Method": "tools/list"})
    assert "MCP-Protocol-Version" in _mismatch(
        message, {"MCP-Protocol-Version": "2025-11-25", "Mcp-Method": "tools/list"})


def test_a_modern_header_on_a_body_without_meta_is_a_mismatch():
    legacy_body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    _mismatch(legacy_body, {"MCP-Protocol-Version": MODERN, "Mcp-Method": "tools/list"})


def test_mcp_method_is_required_and_must_match():
    message = _modern("tools/list")
    assert "Mcp-Method" in _mismatch(message, {"MCP-Protocol-Version": MODERN})
    assert "Mcp-Method" in _mismatch(message, _headers(message, **{"Mcp-Method": "tools/call"}))
    # Header values are case-sensitive.
    _mismatch(message, _headers(message, **{"Mcp-Method": "Tools/List"}))


def test_mcp_name_is_required_for_a_tool_call_and_must_match():
    message = _modern("tools/call", {"name": "list_rules", "arguments": {}})
    assert "Mcp-Name" in _mismatch(message, _headers(message))
    assert "Mcp-Name" in _mismatch(message, _headers(message, **{"Mcp-Name": "scan_component"}))


def test_mcp_name_is_the_uri_of_a_resource_read():
    message = _modern("resources/read", {"uri": "file:///a.txt"})
    assert check_http_headers(message, _headers(message, **{"Mcp-Name": "file:///a.txt"})) is None
    _mismatch(message, _headers(message, **{"Mcp-Name": "file:///b.txt"}))


def test_a_base64_encoded_name_is_decoded_before_the_comparison():
    name = "naïve tool"
    message = _modern("tools/call", {"name": name, "arguments": {}})
    encoded = "=?base64?" + base64.b64encode(name.encode("utf-8")).decode("ascii") + "?="
    assert check_http_headers(message, _headers(message, **{"Mcp-Name": encoded})) is None
    _mismatch(message, _headers(message, **{"Mcp-Name": "=?base64?not base64!?="}))


def test_a_header_value_with_forbidden_characters_is_a_mismatch():
    message = _modern("tools/call", {"name": "list_rules", "arguments": {}})
    _mismatch(message, _headers(message, **{"Mcp-Name": "list_rules\r\nX-Evil: 1"}))
    _mismatch(message, _headers(message, **{"Mcp-Name": "list_rülës"}))


def test_legacy_requests_need_no_new_headers():
    legacy = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
              "params": {"name": "list_rules", "arguments": {}}}
    assert check_http_headers(legacy, {}) is None
    assert check_http_headers(legacy, {"MCP-Protocol-Version": "2025-11-25"}) is None
    # A legacy version named in _meta must still match its header, but Mcp-Method and
    # Mcp-Name came with 2026-07-28.
    named = _modern("tools/list", meta=_meta("2025-11-25"))
    assert check_http_headers(named, {"MCP-Protocol-Version": "2025-11-25"}) is None
    _mismatch(named, {"MCP-Protocol-Version": "2025-06-18"})


def test_a_notification_is_not_header_checked():
    message = _modern("notifications/cancelled", {"requestId": 1})
    del message["id"]
    assert check_http_headers(message, {}) is None
