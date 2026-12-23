"""A file read again under the names its modules go by.

``const { execSync: sh } = require("child_process")`` or ``import subprocess as sp`` renames a call
the detection rules look for by its usual name. :func:`alias_view` writes those names back to the
usual ones, keeping every line where it was, so a rule written for the plain spelling can read the
renamed one. Evidence found on the view is moved to the same lines of the real file with
:func:`evidence_on`. Reading text only; nothing is run or imported.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from skilltotal.file_index import FileIndex, IndexedFile
from skilltotal.models import Evidence

_NAME = r"[A-Za-z_$][\w$]{0,40}"
# The modules whose functions the rules know by their bare names (`execSync(`, `readFileSync(`).
_BARE_MODULES = frozenset({"child_process", "fs", "worker_threads"})
_REQUIRE = r"""require\(\s{0,3}['"](?:node:)?(child_process|dns|fs|http|https|worker_threads)['"]\s{0,3}\)"""  # noqa: E501
_JS_DESTRUCTURED = re.compile(rf"(?:const|let|var)\s{{1,3}}\{{([^{{}}\n]{{1,300}})\}}\s{{0,3}}=\s{{0,3}}{_REQUIRE}")  # noqa: E501
_JS_MODULE_NAME = re.compile(rf"(?:const|let|var)\s{{1,3}}({_NAME})\s{{0,3}}=\s{{0,3}}{_REQUIRE}")
_JS_IMPORT_NAMED = re.compile(
    r"""import\s{1,3}\{([^{}\n]{1,300})\}\s{1,3}from\s{1,3}['"](?:node:)?(child_process|dns|fs|http|https|worker_threads)['"]"""
)
_JS_IMPORT_MODULE = re.compile(
    rf"""import\s{{1,3}}(?:\*\s{{1,3}}as\s{{1,3}})?({_NAME})\s{{1,3}}from\s{{1,3}}['"](?:node:)?(child_process|dns|fs|http|https|worker_threads)['"]"""
)
_JS_ENV_NAME = re.compile(rf"(?:const|let|var)\s{{1,3}}({_NAME})\s{{0,3}}=\s{{0,3}}process\.env\s{{0,3}}(?=[;\n])")  # noqa: E501
_JS_MEMBER = re.compile(
    rf"""(?:const|let|var)\s{{1,3}}({_NAME})\s{{0,3}}=\s{{0,3}}({_NAME})\s{{0,3}}"""
    rf"""(?:\.\s{{0,3}}(\w{{1,40}})|\[\s{{0,3}}(['"])(\w{{1,40}})\4(?:\s{{0,3}}\+\s{{0,3}}(['"])(\w{{1,40}})\6)?\s{{0,3}}\])"""
)
_PY_IMPORT_AS = re.compile(r"^[ \t]*import\s+([\w.]{1,60})\s+as\s+(\w{1,40})[ \t]*$", re.MULTILINE)
_PY_FROM_AS = re.compile(
    r"^[ \t]*from\s+([\w.]{1,60})\s+import\s+([^\n#]{1,300})$", re.MULTILINE
)
_PY_MODULES = frozenset(
    {"urllib.request", "subprocess", "os", "shutil", "requests", "runpy", "tempfile", "stat"}
)
# Every name of the file is looked up in one pass: a pass per renamed import let a 200 KB file of
# renamed imports hold a scan for two minutes, and a limit on their number would hide the next one.
_ANY_NAME = re.compile(r"(?<![\w$.])([\w$]{1,41})(?![\w$])(?!\s{0,3}=(?!=))")
_ANY_OWNER = re.compile(r"(?<![\w$.])([\w$]{1,41})(?=\s{0,3}\.)")


def _swap(text: str, names: dict[str, str]) -> str:
    """``text`` with each name in ``names`` (outside a member access and an assignment target)
    replaced by its usual spelling."""
    if not names:
        return text
    return _ANY_NAME.sub(lambda m: names.get(m.group(1), m.group(1)), text)


def _swap_owners(text: str, modules: dict[str, str]) -> str:
    """``text`` with each module name in ``modules`` replaced where a member of it is read."""
    if not modules:
        return text
    return _ANY_OWNER.sub(lambda m: modules.get(m.group(1), m.group(1)), text)


def _js_names(text: str) -> tuple[dict[str, str], dict[str, str]]:
    names: dict[str, str] = {}
    modules: dict[str, str] = {}

    def usual(module: str, member: str) -> str:
        return member if module in _BARE_MODULES else f"{module}.{member}"

    def named(entries: str, module: str) -> None:
        for entry in entries.split(","):
            parts = [p.strip() for p in re.split(r":|\bas\b", entry)]
            if len(parts) == 2 and re.fullmatch(_NAME, parts[0]) and re.fullmatch(_NAME, parts[1]):
                names[parts[1]] = usual(module, parts[0])

    for m in _JS_DESTRUCTURED.finditer(text):
        named(m.group(1), m.group(2))
    for m in _JS_IMPORT_NAMED.finditer(text):
        named(m.group(1), m.group(2))
    for m in [*_JS_MODULE_NAME.finditer(text), *_JS_IMPORT_MODULE.finditer(text)]:
        if m.group(1) != m.group(2):
            modules[m.group(1)] = m.group(2)
    for m in _JS_MEMBER.finditer(text):
        owner = modules.get(m.group(2))
        member = m.group(3) or (m.group(5) + (m.group(7) or ""))
        if owner is not None:
            names[m.group(1)] = usual(owner, member)
    env = [m.group(1) for m in _JS_ENV_NAME.finditer(text)]
    names.update({e: "process.env" for e in env})
    return names, modules


def _js_view(text: str) -> str:
    names, modules = _js_names(text)
    return _swap_owners(_swap(text, names), modules)


def _py_view(text: str) -> str:
    names: dict[str, str] = {}
    modules: dict[str, str] = {}
    for m in _PY_IMPORT_AS.finditer(text):
        if m.group(1) in _PY_MODULES:
            modules[m.group(2)] = m.group(1)
    for m in _PY_FROM_AS.finditer(text):
        if m.group(1) not in _PY_MODULES:
            continue
        for entry in m.group(2).strip("() ").split(","):
            parts = entry.split()
            if len(parts) == 3 and parts[1] == "as":
                names[parts[2]] = f"{m.group(1)}.{parts[0]}"
    return _swap_owners(_swap(text, names), modules)


def alias_view(f: IndexedFile) -> IndexedFile | None:
    """``f`` with the module and function names its imports renamed written back to their usual
    spelling, or None when the file renames nothing (or is not JavaScript or Python)."""
    if "alias_view" in f.scanner_cache:
        return f.scanner_cache["alias_view"]  # type: ignore[return-value]
    view: IndexedFile | None = None
    if f.suffix in (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"):
        text = _js_view(f.text)
    elif f.suffix == ".py":
        text = _py_view(f.text)
    else:
        text = f.text
    if text != f.text:
        view = IndexedFile(
            path=f.path, relpath=f.relpath, text=text,
            _line_starts=FileIndex._compute_line_starts(text), run_as=f.run_as,
        )
    f.scanner_cache["alias_view"] = view
    return view


def evidence_on(f: IndexedFile, found: list[Evidence]) -> list[Evidence]:
    """Evidence found on an alias view, anchored on the real file at the same lines."""
    return [f.evidence_for_lines(e.line_start, e.line_end) for e in found]


def span_on(f: IndexedFile, view: IndexedFile, span: tuple[int, int]) -> tuple[int, int]:
    """The whole lines of ``f`` that hold ``span``, a span of its alias view: a name written back
    moves the offsets after it, never the lines."""
    starts = [m.start() + 1 for m in re.finditer("\n", f.text)]
    first, last = view.line_of_offset(span[0]), view.line_of_offset(max(span[0], span[1] - 1))
    return (starts[first - 2] if first > 1 else 0,
            starts[last - 1] - 1 if last <= len(starts) else len(f.text))


def read_again(
    f: IndexedFile, rule: Callable[[IndexedFile], list[Evidence]]
) -> list[Evidence]:
    """What ``rule`` finds in ``f`` itself, and, when the file renames its imports, in its alias
    view."""
    found = rule(f)
    if found:
        return found
    view = alias_view(f)
    return evidence_on(f, rule(view)) if view is not None else []


def read_once(
    f: IndexedFile, rule: Callable[[IndexedFile], list[Evidence]]
) -> list[Evidence]:
    """What ``rule`` finds in the alias view of ``f`` when the file renames its imports, else in
    ``f`` itself: one pass, for a rule that is costly to run twice."""
    view = alias_view(f)
    return evidence_on(f, rule(view)) if view is not None else rule(f)
