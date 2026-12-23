"""One declaration per name in a JavaScript or TypeScript file.

``const h = require("https"), c = require("child_process");`` declares two names under one keyword,
which is what every minifier writes. The detection patterns read a name off the keyword in front of
it, so the second name was never seen. :func:`one_per_name` writes the same code with a keyword for
each name that is given a value::

    const h = require("https");const c = require("child_process");

No line is added or removed, so a finding keeps its line numbers. One pass over the brackets of the
code view (comments, regexes and string contents blanked, same offsets); nothing is run.
"""

from __future__ import annotations

import re

_NAME = r"[A-Za-z_$][\w$]{0,100}"
_TOKEN = re.compile(r"[()\[\]{},;]|(?<![\w$.])(?:const|let|var)(?![\w$])")
# What follows the comma when it begins a declared name with a value: `c =`, `c: Type =`, `{a, b} =`
# or `[a, b] =`. A name without a value (`let a, b`) holds nothing a rule could read.
_DECLARED = re.compile(
    rf"\s{{0,200}}(?=(?:{_NAME}\s{{0,40}}(?::[^=;,(){{}}\n]{{1,80}})?|\{{[^{{}}]{{0,300}}\}}\s{{0,40}}"
    rf"|\[[^\[\]]{{0,300}}\]\s{{0,40}})=(?![=>]))"
)


def one_per_name(text: str, code: str) -> str:
    """``text`` with a keyword before every declared name that has a value. ``code`` is its code
    view, at the same offsets."""
    out: list[str] = []
    done = 0
    # One entry per open bracket: the bracket and the keyword of the declaration being read in it.
    stack: list[tuple[str, str]] = [("", "")]
    for m in _TOKEN.finditer(code):
        token = m.group()
        if token in "([{":
            stack.append((token, ""))
        elif token in ")]}":
            if len(stack) > 1:
                stack.pop()
            if token == "}" and stack[-1][1] and _ends_statement(code, m.end()):
                stack[-1] = (stack[-1][0], "")
        elif token == ";":
            stack[-1] = (stack[-1][0], "")
        elif token == ",":
            keyword = stack[-1][1]
            follows = _DECLARED.match(code, m.end()) if keyword else None
            if follows is not None:
                out += (text[done:m.start()], ";", text[m.end():follows.end()], keyword, " ")
                done = follows.end()
        elif stack[-1][0] != "(":
            # Inside a parenthesis it is the head of a loop, where a second keyword is no code.
            stack[-1] = (stack[-1][0], token)
    return "".join((*out, text[done:])) if out else text


def _ends_statement(code: str, at: int) -> bool:
    """Whether the statement a closing brace at ``at`` belongs to is over: a new line follows that
    does not carry on the expression."""
    rest = code[at:at + 200]
    ink = rest.lstrip()
    return "\n" in rest[:len(rest) - len(ink)] and ink[:1] not in tuple(",.=?:&|+-*/)]}([`<>")
