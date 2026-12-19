"""How a workflow's shell text is read for ``workflow_exfil``: commands, pipelines, arguments.

A ``run:`` step is split the way a shell splits it: quotes (also across lines), ``$(...)``,
backquotes, ``( )`` and ``{ }`` groups and here-documents keep their content together, so the body
of a ``curl`` written over ten lines stays with its address. Reading only: nothing is run.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Iterator
from functools import lru_cache

from skilltotal.scanners.shell_script import _NET_CLIENT

# `${{ ... }}`: the runner puts the value in before the shell starts.
ANY_EXPR = re.compile(r"\$\{\{(?:(?!\}\})[^\n]){0,600}\}\}")
_SPECIAL = re.compile(r"[\\\"'`()$<&|;\n{}]")
_SUBSTITUTION = re.compile(r"\$\(|`")
_PAREN = re.compile(r"[\\()]")
_EXPR_BREAKS = re.compile(r"[\s'\"|;&<>()]")
_HEREDOC = re.compile(r"<<-?[ \t]*([\"']?)([A-Za-z_]\w{0,60})\1")
_GROUP = re.compile(
    r"\s*(?:(?:function\s+)?[\w-]{1,60}\s*\(\s*\)\s*|function\s+[\w-]{1,60}\s*)?([({])(?=[\s\S])"
)
_MAX_DEPTH = 6


def flatten(text: str) -> str:
    """``text`` with the blanks, quotes and operators inside each ``${{ }}`` expression replaced,
    so that the expression reads as part of one shell word. Offsets are kept."""
    out: list[str] = []
    at = 0
    for start, end in expressions(text):
        out += (text[at:start], _EXPR_BREAKS.sub("~", text[start:end]))
        at = end
    return "".join([*out, text[at:]]) if out else text


def expressions(text: str) -> Iterator[tuple[int, int]]:
    """Span of each ``${{ ... }}`` of ``text``: closed on its own line, at most 600 characters."""
    at = text.find("${{")
    while at != -1:
        close = text.find("}}", at + 3, at + 605)
        if close == -1 or "\n" in text[at:close]:
            at = text.find("${{", at + 3)
            continue
        yield at, close + 2
        at = text.find("${{", close + 2)


@lru_cache(maxsize=2048)
def _split(
    text: str, *, pipeline: bool
) -> tuple[tuple[tuple[int, int], ...], tuple[tuple[int, int], ...]]:
    """Spans of the parts of ``text`` (commands, or with ``pipeline`` the stages of one command),
    and the spans of the here-document bodies in it. ``text`` is already flattened."""
    parts: list[tuple[int, int]] = []
    bodies: list[tuple[int, int]] = []
    stack: list[str] = []
    pending: list[str] = []
    start = i = 0
    last = ""  # the last character that is not a blank
    n = len(text)
    while i < n:
        m = _SPECIAL.search(text, i)
        if m is None or m.start() > i:  # plain text up to the next character that means something
            j = m.start() if m else n
            last = text[i:j].rstrip()[-1:] or last
            i = j
            continue
        ch = text[i]
        top = stack[-1] if stack else ""
        step = 1
        if top == "'":
            if ch == "'":
                stack.pop()
        elif ch == "\\":
            step = 2
        elif ch == '"':
            if top == '"':
                stack.pop()
            else:
                stack.append('"')
        elif text.startswith("$(", i):
            stack.append("(")
            step = 2
        elif ch == "`":
            if top == "`":
                stack.pop()
            else:
                stack.append("`")
        elif top == '"':
            pass
        elif ch == "'":
            stack.append("'")
        elif ch == "(":
            stack.append("(")
        elif ch == ")":
            if top == "(":
                stack.pop()
        elif ch == "{" and text[i + 1:i + 2].isspace() and last in ("", ";", "|", "&", "\n", ")"):
            stack.append("{")
        elif ch == "}" and top == "{" and last in (";", "\n", "}", ")", "&"):
            stack.pop()
        elif ch == "<" and text.startswith("<<<", i):
            step = 3
        elif ch == "<" and (m := _HEREDOC.match(text, i)):
            pending.append(m.group(2))
            step = m.end() - i
        elif ch == "\n" and pending:
            at = i + 1
            for word in pending:
                end = re.compile(rf"^[ \t]*{word}[ \t]*$", re.MULTILINE).search(text, at)
                stop = end.start() if end else n
                bodies.append((at, stop))
                at = end.end() if end else n
            pending = []
            step = at - i
            if not stack and not pipeline:
                parts.append((start, at))
                start = at
        elif not stack:
            two = text[i:i + 2]
            if pipeline:
                if ch == "|" and two != "||":
                    parts.append((start, i))
                    step = 2 if two == "|&" else 1
                    start = i + step
            elif ch in ";\n" or two in ("&&", "||") or (
                ch == "&" and last not in (">", "<") and two != "&>"
            ):
                if not (ch == "\n" and last in ("|",)):
                    parts.append((start, i))
                    step = 2 if two in ("&&", "||", ";;") else 1
                    start = i + step
        if not ch.isspace() or (ch == "\n" and last != "|"):
            last = ch
        i += step
    parts.append((start, n))
    return tuple((s, e) for s, e in parts if text[s:e].strip()), tuple(bodies)


def commands(text: str, base: int = 0, depth: int = 0) -> Iterator[tuple[int, int]]:
    """Spans of the separate commands of a step (a pipeline is one command). The content of a
    group or a function body is read command by command, unless the group is piped onward."""
    flat = flatten(text)
    for start, end in _split(flat, pipeline=False)[0]:
        while end > start and text[end - 1].isspace():
            end -= 1
        while start < end and text[start].isspace():
            start += 1
        m = _GROUP.match(flat, start, end)
        if m and depth < _MAX_DEPTH and flat[end - 1] == {"(": ")", "{": "}"}[m.group(1)] and (
            len(stages(flat[start:end])) == 1
        ):
            inner = text[m.end():end - 1]
            yield from commands(inner, base + m.end(), depth + 1)
            continue
        yield base + start, base + end


def stages(command: str) -> list[str]:
    """The stages of the pipeline ``command``; the text of a here-document it reads comes first,
    as the input it is."""
    bodies, parts = read_pipeline(command)
    return bodies + parts


def read_pipeline(command: str) -> tuple[list[str], list[str]]:
    """The here-document texts ``command`` reads, and the stages of its pipeline."""
    flat = flatten(command)
    parts, bodies = _split(flat, pipeline=True)
    if not bodies:
        return [], [flat[s:e] for s, e in parts]
    blank = list(flat)
    for s, e in bodies:
        blank[s:e] = " " * (e - s)
    rest = "".join(blank)
    return [flat[s:e] for s, e in bodies], [rest[s:e] for s, e in parts]


def substitutions(text: str, only: re.Pattern[str] | None = None) -> tuple[str, list[str]]:
    """``text`` with each ``$(...)`` and backquoted command blanked, and the commands inside. With
    ``only``, just those whose inside matches it."""
    out = list(text)
    inner: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        m = _SUBSTITUTION.search(text, i)
        if m is None:
            break
        i = m.start()
        j = -1
        if text.startswith("$(", i):
            depth = 1
            j = i + 2
            while j < n and depth:
                p = _PAREN.search(text, j)
                if p is None:
                    j = n
                    break
                j = p.start()
                if text[j] == "\\":
                    j += 1
                else:
                    depth += 1 if text[j] == "(" else -1
                j += 1
            inside = text[i + 2:j - 1] if depth == 0 else text[i + 2:j]
        elif text[i] == "`":
            close = text.find("`", i + 1)
            if close != -1:
                j = close + 1
                inside = text[i + 1:close]
        if j == -1:
            i += 1
            continue
        j = min(j, n)
        if only is None or only.search(inside):
            inner.append(inside)
            out[i:j] = "_" * (j - i)
        i = j
    return "".join(out), inner


# Options of a network client whose value is sent or describes the request, not where it goes.
_VALUE_OPTIONS = {
    "--data": "data", "--data-raw": "data", "--data-binary": "data", "--data-urlencode": "data",
    "--data-ascii": "data", "--json": "data", "--form": "data", "--form-string": "data",
    "--post-data": "data", "--body-data": "data", "--post-file": "data", "--body-file": "data",
    "-Body": "data", "-Headers": "data", "--header": "header", "--user": "user",
    "--user-agent": "data", "--referer": "data", "--cookie": "data", "--request": "method",
}
_SHORT_OPTIONS = {"d": "data", "F": "data", "H": "header", "u": "user", "A": "data",
                  "e": "data", "b": "data", "X": "method"}
_SHORT_END = re.compile(r"-[a-zA-Z0-9]{0,8}$")


def client_words(stage: str) -> list[tuple[str, str]] | None:
    """``(kind, word)`` for each argument of the network client ``stage`` runs: ``address`` for a
    plain word, ``data`` / ``header`` / ``user`` / ``method`` for the value of such an option. None
    when the words cannot be told apart (an open quote)."""
    flat = flatten(stage)
    client = _NET_CLIENT.search(flat)
    if client is None:
        return []
    try:
        words = shlex.split(flat[client.end():], posix=True)
    except ValueError:
        return None
    out: list[tuple[str, str]] = []
    kind = ""
    for word in words:
        if kind:
            out.append((kind, word))
            kind = ""
        elif word.startswith("--") or word in _VALUE_OPTIONS:
            name, equals, value = word.partition("=")
            found = _VALUE_OPTIONS.get(name, "")
            if equals:
                out.append((found or "address", value))
            else:
                kind = found
        elif word.startswith("-") and len(word) > 1:
            if _SHORT_END.match(word) and word[-1] in _SHORT_OPTIONS:
                kind = _SHORT_OPTIONS[word[-1]]
            elif word[1] in _SHORT_OPTIONS:
                out.append((_SHORT_OPTIONS[word[1]], word[2:]))
            elif not _SHORT_END.match(word):
                out.append(("address", word))
        else:
            out.append(("address", word))
    return out
