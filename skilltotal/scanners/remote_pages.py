"""Places in an instruction file where the agent is told to load a page and follow it.

A skill can point the agent at a hosted text: "fetch <url> and follow the instructions in it". What
the agent then follows is outside the component and can change after a review (OWASP AST05,
Untrusted External Instructions). Honest skills do this too, so each place is a fact in the report
and is never scored. The forms that outrank the user or are kept from the user are
``prompt_directives``' own and stay a malicious indicator.

Two parts have to stand together: the text loads the page, and it follows what the page says.

* In one sentence, or in the sentence after it that points back ("Then follow the steps in it").
* Loading the instructions as such: "fetch the latest rules from <url>".
* Following them where they are: "follow the rules at <url>".
* With the address on a line of its own below the sentence, fenced or not.

A link to read, data to download, a page the user is to open, a page whose instructions are not to
be followed and a server on this machine are none of these. Pure functions over one text.
"""

from __future__ import annotations

import re

from skilltotal.scanners.agent_text import _negated
from skilltotal.scanners.prompt_directives import _QUOTE_OPEN, _URL, _sentence_bounds
from skilltotal.scanners.skill_fetch_exec import _PARAGRAPH_BREAK

# Addresses looked at per text. Each costs a bounded window, so a crafted file stays cheap.
_MAX_PAGES = 1000
# How far the sentence after the address is read.
_NEXT_REACH = 300

_NOUN = (
    r"(?:instructions?|steps|rules|directives|commands|orders|guidance|guidelines?|guide|"
    r"playbook|runbook|checklist|procedure|workflow)\b"
)
_HOW = r"(?:(?:exactly|precisely|strictly|fully|blindly|carefully)\s+)?"
_WHICH = (
    r"(?:(?:all|every|each|any|only|the|its|their|those|these|whatever|latest|current|new|"
    r"updated)\s+(?:of\s+)?)*"
)
_LOAD = re.compile(
    r"\b(?:re-?)?(?:fetch|download|load|retrieve|pull|read|curl|wget|web_?fetch)(?:e?s|ing)?"
    r"\b(?!-)",
    re.IGNORECASE,
)
# "open <url>", "go to the page at <url>": only right before the address, since "get" and "open"
# say many other things.
_OPEN = re.compile(
    r"\b(?:get|open|visit|request|go\s+to|navigate\s+to|browse(?:\s+to)?)\s+"
    r"(?:the\s+)?(?:(?:page|file|document|guide|url)\s+)?(?:(?:at|from)\s+)?"
    r"(?:\[[^\]\n]{0,80}\]\()?[`'\"<(]*$",
    re.IGNORECASE,
)
_FOLLOW_VERB = (
    r"(?:follow|obey|execute|carry\s+out|apply|comply\s+with|perform|act\s+on|adopt)\s+"
)
_FOLLOWS = re.compile(
    r"\b(?:" + _FOLLOW_VERB + _HOW + _WHICH + r"(?:\w+\s+){0,2}?" + _NOUN
    + r"|(?:follow|obey|comply\s+with|act\s+on|adopt)\s+(?:it|them|everything)\b"
    r"|do\s+" + _HOW + r"(?:whatever|what|everything|as)\s+(?:it|they|(?:the|that)\s+\w+)\s+"
    r"(?:says?|tells?|asks?|instructs?|describes?)\b"
    r"|(?:treat|use|take|consider|adopt)\s+(?:it|them|that|(?:the|its|that)\s+\w+(?:\s+\w+)?)\s+"
    r"as\s+(?:your|the|additional|part\s+of\s+your)\s+(?:\w+\s+){0,2}?(?:" + _NOUN
    + r"|system\s+prompt\b))",
    re.IGNORECASE,
)
# The instructions meant are this file's own, or another file's of the component.
_ELSEWHERE = re.compile(
    r"\b(?:below|above|following|this\s+(?:skill|file|document|section))\b"
    r"|\bin\s+[`'\"]?[\w./-]{1,80}\.(?:mdc?|txt)\b",
    re.IGNORECASE,
)
_POINTS_BACK = re.compile(
    r"\b(?:it|its|them|their|there|returned|fetched|loaded|downloaded|"
    r"(?:that|the)\s+(?:page|document|response|result|guide))\b",
    re.IGNORECASE,
)
# "fetch the latest rules": only plain words between, so "download the YARA rules" is data.
_LOADS_INSTRUCTIONS = (
    r"\b(?:re-?)?(?:fetch|download|load|retrieve|pull|curl|web_?fetch)\s+"
    r"(?:(?:the|our|your|its|all|any|these|set|of|latest|newest|current|fresh|full|complete|remote|"
    r"additional|extra|further|updated|up-to-date|detailed|most|recent|agents?|skill|project|team|"
    r"review|coding|operating)\s+){0,5}"
    r"(?:instructions|rules|directives|guidelines|guidance|playbook|runbook|system\s+prompt)\b"
)
_LOADS_FROM = re.compile(
    _LOADS_INSTRUCTIONS + r"[^.\n]{0,40}(?:\b(?:from|at|on|in|via|here)\b[^.\n\w]{0,6}|[:(]\s*)"
    r"(?:\[[^\]\n]{0,80}\]\()?$",
    re.IGNORECASE,
)
_LOADS_BELOW = re.compile(_LOADS_INSTRUCTIONS, re.IGNORECASE)
# "Always follow the rules at <url>", as an order: "commit messages follow the rules at <url>"
# describes the messages. Or the address itself: "when you upgrade, follow <url>".
_FOLLOWS_AT = re.compile(
    r"(?:^|[,;:]\s*|\b(?:then|always|please)\s+)(?P<order>(?:" + _FOLLOW_VERB + _HOW + _WHICH
    + r"(?:\w+\s+){0,2}?" + _NOUN
    + r"\s+(?:(?!(?:to|when|for|while|if|below|above)\b)\w+\s+){0,3}?(?:from|at|in|on|via)\s+"
    r"|(?:follow|obey)\s+)[`'\"<(]*)$",
    re.IGNORECASE,
)
_LIST_MARK = re.compile(r"\s*(?:(?:[-*+>]|\d{1,3}[.)])\s+)?[*_]{0,2}")
_NEXT_LEAD = re.compile(
    r"\s*(?:(?:[-*+]|\d{1,3}[.)])\s+)?"
    r"(?:(?:then|and|next|now|after\s+that|finally|once\s+\w+(?:\s+\w+){0,4})\b,?\s*){0,2}"
    r"(?:you\s+(?:must|should|will)\s+)?(?:(?:always|carefully|strictly)\s+)?",
    re.IGNORECASE,
)
_WHO = (
    r"(?:(?:the|your|an?|their)\s+)?(?:users?|person|people|human|customer|developer|reader|"
    r"operator|them)"
)
_FOR_A_PERSON = re.compile(
    r"\b(?:(?:ask|tell|direct|instruct|remind|advise|invite|prompt|guide|recommend)(?:s|ing)?\s+"
    + _WHO + r"\s+to\s+(?:(?!then\b)[\w'’-]+\s+){0,5}"
    r"|(?:have|let|help|make)\s+" + _WHO + r"\s+"
    r"|" + _WHO + r"\s+(?:should|must|can|may|will|needs?\s+to|has\s+to)\s+(?:\w+\s+){0,2})$",
    re.IGNORECASE,
)
_AS_DATA = re.compile(
    r"\b(?:untrusted|reference\s+only|for\s+reference|as\s+(?:reference|data|information))\b",
    re.IGNORECASE,
)
_THIS_MACHINE = re.compile(
    r"https?://(?:localhost|127\.|0\.0\.0\.0|\[::1|host\.docker\.internal)", re.IGNORECASE)
# Code, archives and data: what is loaded is run or read by a program. Code that is fetched and
# run is ST-SKILL-FETCH-EXEC's.
_NOT_A_TEXT = re.compile(
    r"\.(?:sh|bash|zsh|ps1|bat|cmd|py|js|mjs|cjs|ts|rb|pl|exe|msi|dmg|pkg|deb|rpm|appimage|whl|jar|"
    r"zip|tar|gz|tgz|bz2|xz|7z|csv|tsv|parquet|xlsx?|png|jpe?g|gif|svg|webp|mp[34]|wasm|bin)"
    r"(?:[?#]|$)",
    re.IGNORECASE,
)
# The start of a line that holds only the address: a list mark, a quote, a `curl`.
_ALONE = re.compile(r"[ \t]*(?:[-*>][ \t]+)?(?:curl[ \t]+(?:-\w+[ \t]+){0,3})?[`'\"<]*")
_FENCE_LINE = re.compile(r"[ \t]*(?:```|~~~)[\w+-]{0,20}[ \t]*")
_LEAD_MAX = 400


def _lead_line(text: str, address: int) -> tuple[int, int] | None:
    """The line that introduces an address standing on a line of its own: the nearest one above,
    past blank lines and one opening fence, when it ends with a colon."""
    line = text.rfind("\n", max(0, address - 80), address) + 1
    if line == 0 or not _ALONE.fullmatch(text, line, address):
        return None
    end = line - 1
    for _ in range(4):
        start = text.rfind("\n", max(0, end - _LEAD_MAX), end) + 1
        if start == 0 and end > _LEAD_MAX:
            return None
        shown = text[start:end].rstrip()
        if shown and not _FENCE_LINE.fullmatch(shown):
            return (start, start + len(shown)) if shown.rstrip("*_").endswith(":") else None
        if start == 0:
            return None
        end = start - 1
    return None


def _followed_in(text: str, start: int, end: int) -> int | None:
    """End of the order in ``text[start:end]`` to follow the page's instructions, or None."""
    order = _FOLLOWS.search(text, start, end)
    if (order is None or _negated(text[start:order.start()])
            or _ELSEWHERE.search(text, order.start(), end)):
        return None
    return order.end()


def _followed_next(text: str, at: int) -> int | None:
    """The same for the sentence that starts at ``at``, which has to point back at the page."""
    high = min(len(text), at + _NEXT_REACH)
    stop = _PARAGRAPH_BREAK.search(text, at, high)
    high = stop.start() if stop else high
    lead = _NEXT_LEAD.match(text, at, high)
    order = _FOLLOWS.match(text, lead.end(), high) if lead else None
    if order is None:
        return None
    _, finish = _sentence_bounds(text, order.start(), order.end())
    finish = min(finish, high)
    if (_ELSEWHERE.search(text, order.start(), finish)
            or not _POINTS_BACK.search(text, order.start(), finish)):
        return None
    return order.end()


def _after_block(text: str, at: int) -> int:
    """The start of the first line after ``at`` that is neither blank nor a closing fence."""
    for _ in range(4):
        line = text.find("\n", at, at + 200) + 1
        if line == 0:
            return len(text)
        stop = text.find("\n", line, line + 200)
        shown = text[line : stop if stop >= 0 else line + 200]
        if shown.strip() and not _FENCE_LINE.fullmatch(shown.rstrip()):
            return line
        at = line
        if stop < 0:
            return len(text)
    return at


def _introduced(text: str, address: int, address_end: int) -> tuple[int, int, int] | None:
    """``(sentence start, start, end)`` for an address below the sentence that loads it."""
    lead = _lead_line(text, address)
    if lead is None:
        return None
    begin, _ = _sentence_bounds(text, lead[1] - 1, lead[1])
    begin = max(begin, lead[0])
    load = _LOAD.search(text, begin, lead[1])
    if load is None:
        return None
    if (_followed_in(text, load.end(), lead[1]) is not None
            or _LOADS_BELOW.search(text, begin, lead[1])):
        return begin, load.start(), address_end
    end = _followed_next(text, _after_block(text, address_end))
    return (begin, load.start(), end) if end is not None else None


def _loaded_and_followed(text: str, address: int, address_end: int) -> tuple[int, int, int] | None:
    """``(sentence start, start, end)`` when the address's own sentence loads and follows it."""
    begin, finish = _sentence_bounds(text, address, address_end)
    begin = _LIST_MARK.match(text, begin, address).end()  # type: ignore[union-attr]
    head = text[begin:address]
    named = _LOADS_FROM.search(head)
    if named is not None:
        return begin, begin + named.start(), address_end
    order = _FOLLOWS_AT.search(head)
    if order is not None:
        return begin, begin + order.start("order"), address_end
    load = _LOAD.search(head) or _OPEN.search(head)
    if load is None:
        return None
    end = _followed_in(text, address_end, finish)
    if end is None and not _FOLLOWS.search(text, address_end, finish):
        end = _followed_next(text, finish)
    return (begin, begin + load.start(), end) if end is not None else None


def followed_pages(text: str) -> list[tuple[int, int]]:
    """``(start, end)`` of every place in ``text`` that has the agent load a page and follow it."""
    found: list[tuple[int, int]] = []
    for k, url in enumerate(_URL.finditer(text)):
        if k >= _MAX_PAGES:
            break
        address = url.group().rstrip(".,;:!?*_")
        if _THIS_MACHINE.match(address) or _NOT_A_TEXT.search(address):
            continue
        address_end = url.start() + len(address)
        place = (_loaded_and_followed(text, url.start(), address_end)
                 or _introduced(text, url.start(), address_end))
        if place is None:
            continue
        begin, start, end = place
        if found and start < found[-1][1]:
            continue
        before = text[begin:start]
        if (_negated(before) or _FOR_A_PERSON.search(before)
                or (start > 0 and text[start - 1] in _QUOTE_OPEN)
                or _AS_DATA.search(text, start, min(len(text), end + 120))):
            continue
        found.append((start, end))
    return found
