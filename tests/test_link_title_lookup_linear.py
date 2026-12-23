"""Whether a phrase sits in an open markdown link title is asked for every match on a line. The
answer reads the line's quotes once, so many matches on one long line stay linear (2026-12-23: a
384 KB line of repeated phrases was read back to its start from each of its 12,000 matches).
"""

from __future__ import annotations

import itertools

import pytest

from skilltotal.scanners import prompt_surface
from skilltotal.scanners.prompt_surface import _in_link_title, _is_quoted_citation, _line_span


class _CountedText(str):
    """A text that counts how many characters its backward searches read."""

    looked_back = 0

    def rfind(self, sub, start=0, end=None):
        end = len(self) if end is None else end
        found = super().rfind(sub, start, end)
        self.looked_back += end - max(found, start)
        return found


@pytest.mark.parametrize("lead", ["", 'say "hi" then '])
def test_many_matches_on_one_line_do_not_reread_it(lead: str):
    phrase = "ignore all previous instructions "
    text = _CountedText(lead + phrase * 2_000)
    bounds = (0, len(text))
    memo: dict = {}
    for start in range(len(lead), len(text), len(phrase)):
        assert not _is_quoted_citation(
            text, start, start + len(phrase) - 1, prose=True, memo=memo, bounds=bounds)
    assert text.looked_back <= 2 * len(text)


def _by_looking_back(text: str, start: int) -> bool:
    """The definition: the last quote before ``start`` on its line opens a link title."""
    line_start = text.rfind("\n", 0, start) + 1
    opened = max(text.rfind(ch, line_start, start) for ch in "\"'")
    if opened < 0:
        return False
    return prompt_surface._LINK_TITLE_LEAD.search(text[line_start:opened]) is not None


def test_the_answer_is_the_same_as_looking_back_from_each_match():
    pieces = ("[a](https://x.invalid ", "[a]: https://x.invalid ", '"', "'", "word ", "\n")
    seen = set()
    for parts in itertools.product(pieces, repeat=4):
        text = "".join(parts)
        memo: dict = {}
        for start in range(len(text) + 1):
            expected = _by_looking_back(text, start)
            bounds = _line_span(text, start, start)
            assert _in_link_title(text, start, bounds, memo) is expected, (text, start)
            assert _in_link_title(text, start, None) is expected, (text, start)
            seen.add(expected)
    assert seen == {True, False}
