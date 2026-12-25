"""A cheap first look in front of a large case-insensitive regex, with the same matches.

Python's ``re`` tries every branch of an alternation at every position when IGNORECASE is on: it
builds no table of possible first characters. A pattern of thirty phrases then costs microseconds
per character of a file that holds none of them. ``with_lead`` puts a lookahead in front that asks,
without case folding, whether the next few characters can begin any branch at all::

    ignore\\s+previous|disregard\\s+all   ->   (?-i:(?=[iI][gG][nN]|[dD][iI][sS]))(?:<the pattern>)

The lookahead is worked out from the parsed pattern, never written by hand, and only ever allows too
much: whatever it cannot describe (a category, a wide class, an optional part) ends the lead there,
and a pattern with a branch that can begin with anything is returned as it is. So the matches, their
spans and their groups are those of the pattern itself.
"""

from __future__ import annotations

import re
import warnings
from collections.abc import Iterable
from typing import Any

with warnings.catch_warnings():
    warnings.simplefilter("ignore", DeprecationWarning)
    try:
        from re import _parser as _sre  # type: ignore[attr-defined]
    except ImportError:  # Python 3.10
        try:
            import sre_parse as _sre  # type: ignore[no-redef]
        except ImportError:  # neither is public: without them every pattern is read as written
            _sre = None

# Characters of a lead, and how many different leads a pattern may have.
LEAD_CHARS = 4
MAX_LEADS = 600
# The non-ASCII characters IGNORECASE takes for an ASCII letter.
_ALSO = {"i": "\u0130\u0131", "s": "\u017f", "k": "\u212a"}
# A class with more members than this ends the lead.
_MAX_CLASS = 12
_GLOBAL_FLAGS = re.compile(r"\A\(\?[aimsux]+\)")

# One character of a lead: the characters that may stand there.
Chars = frozenset[str]
# A lead, and whether what follows it in the pattern is known (False: it ends here).
Lead = tuple[tuple[Chars, ...], bool]


class _Unknown(Exception):
    """Something the lead cannot describe."""


def _cased(code: int, ignore_case: bool) -> Chars:
    char = chr(code)
    if not ignore_case:
        return frozenset(char)
    if code >= 128:
        raise _Unknown
    return frozenset({char.lower(), char.upper(), *_ALSO.get(char.lower(), "")})


def _class(items: Iterable[tuple[Any, Any]], ignore_case: bool) -> Chars:
    out: set[str] = set()
    for op, av in items:
        name = str(op)
        if name == "LITERAL":
            out |= _cased(av, ignore_case)
        elif name == "RANGE" and av[1] - av[0] < _MAX_CLASS:
            for code in range(av[0], av[1] + 1):
                out |= _cased(code, ignore_case)
        else:
            raise _Unknown
    if len(out) > 3 * _MAX_CLASS:
        raise _Unknown
    return frozenset(out)


def _joined(leads: set[Lead], after: set[Lead]) -> set[Lead]:
    out: set[Lead] = set()
    for chars, known in leads:
        if not known or len(chars) >= LEAD_CHARS:
            out.add((chars[:LEAD_CHARS], False))
            continue
        for more, more_known in after:
            both = chars + more
            out.add((both[:LEAD_CHARS], more_known and len(both) < LEAD_CHARS))
        if len(out) > MAX_LEADS:
            raise _Unknown
    return out


def _leads(items: Iterable[tuple[Any, Any]], ignore_case: bool) -> set[Lead]:
    """Every way the parsed ``items`` can begin."""
    leads: set[Lead] = {((), True)}
    for op, av in items:
        if not any(known for _, known in leads):
            break
        try:
            after = _item_leads(str(op), av, ignore_case)
        except _Unknown:
            after = {((), False)}
        leads = _joined(leads, after)
    return leads


def _item_leads(name: str, av: Any, ignore_case: bool) -> set[Lead]:
    if name == "LITERAL":
        return {((_cased(av, ignore_case),), True)}
    if name == "IN":
        return {((_class(av, ignore_case),), True)}
    if name in ("AT", "ASSERT", "ASSERT_NOT"):
        return {((), True)}  # takes no characters: leaving it out only allows more
    if name == "SUBPATTERN":
        _group, added, removed, inner = av
        if removed & re.IGNORECASE:
            ignore_case = False
        if added & re.IGNORECASE:
            ignore_case = True
        return _leads(inner, ignore_case)
    if name == "BRANCH":
        out: set[Lead] = set()
        for branch in av[1]:
            out |= _leads(branch, ignore_case)
        return out
    if name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
        least, most, inner = av
        once = _leads(inner, ignore_case)
        if least == most == 1:
            return once
        # After the first round comes another or what follows: the lead stops at the first.
        first = {(chars, False) for chars, _ in once}
        return first | {((), True)} if least == 0 else first
    raise _Unknown


def _char_regex(chars: Chars) -> str:
    if len(chars) == 1:
        return re.escape(next(iter(chars)))
    return "[" + "".join(re.escape(c) for c in sorted(chars)) + "]"


def _tree_regex(leads: set[tuple[Chars, ...]]) -> str:
    """One regex for all the leads, those that begin alike under one branch."""
    if () in leads:
        return ""
    by_first: dict[Chars, set[tuple[Chars, ...]]] = {}
    for lead in leads:
        by_first.setdefault(lead[0], set()).add(lead[1:])
    branches = [_char_regex(first) + _tree_regex(rest)
                for first, rest in sorted(by_first.items(), key=lambda kv: sorted(kv[0]))]
    return branches[0] if len(branches) == 1 else "(?:" + "|".join(branches) + ")"


def lead_of(pattern: re.Pattern[str]) -> str | None:
    """The regex (to be read without IGNORECASE) for what ``pattern`` can begin with, or None when
    a match may begin with anything or the parser is not one this module knows."""
    if _sre is None:
        return None
    flags = pattern.flags & ~re.UNICODE
    try:
        parsed = _sre.parse(pattern.pattern, flags)
        leads = {chars for chars, _ in _leads(parsed, bool(pattern.flags & re.IGNORECASE))}
    except Exception:  # the parser is not public: another signature or tree only costs the speed
        return None
    return None if () in leads else _tree_regex(leads)


def with_lead(pattern: re.Pattern[str]) -> re.Pattern[str]:
    """``pattern`` with its lead looked for first. The same matches, spans and groups; the pattern
    itself when it has no lead."""
    if pattern.flags & (re.VERBOSE | re.LOCALE):
        return pattern
    lead = lead_of(pattern)
    if lead is None:
        return pattern
    # `(?i)` may stand only at the very start; pattern.flags holds what it sets.
    written = _GLOBAL_FLAGS.sub("", pattern.pattern)
    try:
        return re.compile(f"(?-i:(?={lead}))(?:{written})", pattern.flags)
    except re.error:
        return pattern


# How much text a pattern reads as written before its lead is worked out: parsing and compiling it
# again takes milliseconds, which a scan of a few files would not earn back.
WORTH_CHARS = 200_000
_MAX_PATTERNS = 5000
_read: dict[re.Pattern[str], int] = {}
_ready: dict[re.Pattern[str], re.Pattern[str]] = {}


def quick(pattern: re.Pattern[str], text: str) -> re.Pattern[str]:
    """The pattern to read ``text`` with: ``pattern``, or once it has read enough text, the same
    pattern with its lead in front. What it finds is the same either way.

    Only for the engine's own patterns: they are kept as long as the process lives, so one built
    from a scanned file's names is read with its own ``finditer``."""
    ready = _ready.get(pattern)
    if ready is not None:
        return ready
    seen = _read.get(pattern, 0) + len(text)
    if seen < WORTH_CHARS:
        if len(_read) >= _MAX_PATTERNS:
            _read.clear()
        _read[pattern] = seen
        return pattern
    if len(_ready) >= _MAX_PATTERNS:
        _ready.clear()
    ready = _ready[pattern] = with_lead(pattern)
    return ready
