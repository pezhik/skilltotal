"""The record check's callee pattern (``mcp._RECORD_CALLEE``) is bounded.

A scanned component chooses its own text. Unbounded, the pattern could start at every character
of a long name and read it to the end: the regex timing check measured 31 s on 32,000 characters
(2026-12-08). It now starts a name only where no identifier character precedes it and reads at
most 200 characters per part, like the other callee patterns (``secret_exfil._JS_CALLEE``,
``agent_config._CALLEE``). These tests pin both bounds and that real call shapes still resolve
to the same name.
"""

from __future__ import annotations

import pytest

from skilltotal.scanners import mcp


def _callee(text: str):
    """The pattern called the way the record check calls it: up to the opening parenthesis."""
    paren = text.rindex("(")
    m = mcp._RECORD_CALLEE.search(text, max(0, paren - 200), paren)
    return m.group(0) if m else None


@pytest.mark.parametrize(
    ("text", "callee"),
    [
        ("  logger.info(", "logger.info"),
        ("x = await this.#client?.send(", "await this.#client?.send"),
        ("track(", "track"),
        ("$.ajax(", "$.ajax"),
        ("server.registerTool(", "server.registerTool"),
        ("};\nfoo_bar$1.baz(", "foo_bar$1.baz"),
    ],
)
def test_record_callee_still_finds_the_called_name(text, callee):
    assert _callee(text) == callee


def test_a_name_does_not_start_inside_another_word():
    # "9abc" is no identifier; before, the search began at "a" and returned "abc".
    text = "9abc("
    assert mcp._RECORD_CALLEE.search(text, 0, len(text) - 1) is None


def test_a_name_longer_than_the_bound_is_not_read():
    # Before, a 5,000-character run of name characters was read whole from its first character.
    text = "a" * 5_000 + "("
    assert mcp._RECORD_CALLEE.search(text, 0, len(text) - 1) is None
    # A dotted part over the bound ends the chain the same way.
    text = "obj." + "b" * 300 + "("
    assert mcp._RECORD_CALLEE.search(text, 0, len(text) - 1) is None
