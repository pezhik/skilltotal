"""A regular expression for a list of names taken from the scanned file."""

from __future__ import annotations

import re
from collections.abc import Iterable

_TRIE_FROM = 16


def any_of(names: Iterable[str]) -> str:
    """An alternation of ``names``, without brackets around it. A long list is written as a trie
    (`s(?:0|1(?:0)?)`): the regex engine tries the alternatives one by one at each offset, and a
    bundle can bind a thousand names (a crafted file, a hundred thousand)."""
    names = list(names)
    if len(names) <= _TRIE_FROM:
        return "|".join(re.escape(n) for n in names)
    trie: dict = {}
    for name in names:
        node = trie
        for ch in name:
            node = node.setdefault(ch, {})
        node[""] = {}
    return _trie_pattern(trie)


def _trie_pattern(node: dict) -> str:
    """The regex of the words below ``node`` of a trie (the key "" marks a word's end)."""
    branches = [re.escape(ch) + _trie_pattern(child) for ch, child in node.items() if ch]
    if not branches:
        return ""
    body = "(?:" + "|".join(branches) + ")"
    if len(branches) == 1 and "" not in node:
        body = branches[0]
    return body + "?" if "" in node else body
