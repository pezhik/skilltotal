"""What still works and is removed in the next major release, and what to use instead.

The one list of it: ``tests/test_deprecations.py`` holds each entry to the promise in
``docs/releasing.md``. An option listed here is hidden from the help and warns on stderr. An agent
reads what a hook prints, so a deprecated hook says it at install time and in ``hook status``, never
in an answer.
"""

from __future__ import annotations

REMOVED_IN = "2.0.0"

# As typed after `skilltotal`: what to do instead.
DEPRECATED = {
    "scan --fail-on-high": "use `skilltotal scan <source> --fail-on high`; used alone, it does "
                           "the same",
    "scan --provenance": "it has no replacement, and never changed the score or the verdict",
    "inventory --write-accept": "use `skilltotal guard --installed --block-on high --write-accept "
                                "FILE`, which drafts the same entries",
    "watch --known-malware": "it has no effect on `watch`; `skilltotal guard --installed "
                             "--known-malware` does this check",
    "hook windsurf": "Windsurf's hooks page now describes Devin's hooks, which `skilltotal hook "
                     "install --agent devin` sets up; they check shell commands, not MCP servers",
}


def notice(item: str) -> str:
    """One line that says ``item`` is deprecated and what to do about it."""
    return (f"`skilltotal {item}` is deprecated and will be removed in {REMOVED_IN}: "
            f"{DEPRECATED[item]}")
