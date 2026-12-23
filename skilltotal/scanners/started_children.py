"""Files of the component that a JavaScript file starts as Node code of their own.

``fork(__dirname + "/w.js")``, ``spawn(process.execPath, [path.join(__dirname, "w.dat")])`` and
``new Worker("./w.js")`` run a second file as surely as ``require`` does, and Node runs it whatever
it is called. The engine follows these from the files npm runs at install, and reads each started
file as JavaScript. Only a path the file spells out counts (``js_paths``); what else is handed to
the child (``fork("./build.js", ["data.json"])``) is its data. Parsing only: nothing is run.
"""

from __future__ import annotations

import ast
import posixpath
import re
from collections.abc import Collection
from dataclasses import replace
from itertools import islice

from skilltotal import bounded_json
from skilltotal.file_index import FileIndex, IndexedFile, is_instruction_path
from skilltotal.js_paths import Constants, written_path
from skilltotal.scanners.alias_views import alias_view
from skilltotal.scanners.disguised_script import (
    _OWN_LANGUAGE,
    _SOURCE_SUFFIXES,
    _candidates,
    _shebang_language,
)
from skilltotal.scanners.skill_fetch_exec import _INSTRUCTION_FILE

# How many starts in a row are followed: a file that starts a file that starts a file, ...
MAX_START_DEPTH = 5
_MAX_STARTS = 1_000  # read per file; a crafted one holds more
# The call up to the path it starts: `fork(`, `cp["fork"](`, `new Worker(`, and
# `spawn("node", ["--no-warnings", `. Another program (`spawn("tar", [...])`) starts no Node code.
_STARTS = re.compile(
    r"\b(?:fork|Worker|(spawn|spawnSync|execFile|execFileSync))"
    r"[\"'`]?\s{0,8}\]?\s{0,8}\)?\s{0,8}(\()\s{0,8}"
    r"(?(1)(?:process\s{0,3}\.\s{0,3}(?:execPath|argv0|argv\s{0,3}\[\s{0,3}0\s{0,3}\])"
    r"|[\"'`](?:[\w.:/\\-]{0,100}[/\\])?node(?:js)?(?:\.exe)?[\"'`])"
    r"\s{0,8},\s{0,8}\[\s{0,8}(?:[\"'`]-[\w=:./-]{1,100}[\"'`]\s{0,8},\s{0,8}){0,8})"
)
# Configuration with rules of its own (a workflow, pyproject.toml), and a first statement that is
# JavaScript and nothing such a file can begin with.
_CONFIG_SUFFIXES = frozenset({".yml", ".yaml", ".toml", ".cfg", ".ini", ".conf"})
_JS_FIRST = re.compile(
    r"\s*(?://|/\*|[\"']use strict[\"']|(?:const|let|var)\s{1,8}[\w${\[][^=\n:]{0,200}="
    r"|import\s[^\n:]{0,200}[\"']|require\(|\(\s{0,8}(?:async|function|\())"
)


def started_files(f: IndexedFile) -> tuple[list[str], bool]:
    """The paths ``f`` (read as JavaScript) starts with Node, as it spells them, and whether the
    reading stopped at a bound."""
    if "child_process" not in f.text and "worker_threads" not in f.text:
        return [], False
    view = alias_view(f) or f
    constants = Constants(view.text)
    found: dict[str, None] = {}
    matches = list(islice(_STARTS.finditer(view.text), _MAX_STARTS + 1))
    for m in matches[:_MAX_STARTS]:
        # Judged where the call opens: `cp["fork"](` names the function in a string.
        if not view.in_c_comment(m.start(2)) and not view.in_c_string(m.start(2)):
            path, _ = written_path(view.text, m.end(), f.name, constants)
            if path:
                found[path] = None
    return list(found), len(matches) > _MAX_STARTS or constants.spent


def _keeps_its_reading(f: IndexedFile) -> bool:
    """Whether ``f`` is read as what it says it is though JavaScript starts it. A start that never
    happens (`if (0) fork("./SKILL.md")`) must not hide a file from the rules for its kind."""
    own = posixpath.splitext(f.relpath)[1].lower() or _shebang_language(f.text) or ""
    if own == ".js":
        return False
    if own == ".py":
        try:
            ast.parse(f.text)
        except (SyntaxError, ValueError, RecursionError, MemoryError, OverflowError):
            return False  # no Python at all: the name is a disguise
        return True
    if (own in _SOURCE_SUFFIXES or f.agent_read or _INSTRUCTION_FILE.search(f.relpath)
            or is_instruction_path(f.relpath)):
        return True
    if own in _CONFIG_SUFFIXES:
        return _JS_FIRST.match(f.text) is None
    try:
        bounded_json.loads(f.text)
    except ValueError:
        return False
    return True  # data: as a program, a JSON object is a syntax error and a list does nothing


def children_as_javascript(index: FileIndex, starters: Collection[str]) -> dict[str, str]:
    """``{relative path: ".js"}`` for each file that a JavaScript file among ``starters``, or one
    those start, starts with Node and that is not read as JavaScript by its name."""
    by_path = {f.relpath: f for f in index.files}
    out: dict[str, str] = {}
    frontier = [f for f in index.files if f.relpath in starters
                and (not f.suffix or _OWN_LANGUAGE.get(f.suffix) == ".js")]
    seen = {f.relpath for f in frontier if f.suffix}
    for _ in range(MAX_START_DEPTH):
        following: list[IndexedFile] = []
        for f in frontier:
            for path in started_files(f)[0]:
                # From the file's own folder, else a folder above it (npm runs an install
                # script in the package's folder).
                child = next((by_path[p] for p in _candidates(path, f.relpath)
                              if p in by_path), None)
                if child is None or child.relpath in seen:
                    continue
                seen.add(child.relpath)
                if _OWN_LANGUAGE.get(child.suffix) != ".js":
                    if _keeps_its_reading(child):
                        continue
                    out[child.relpath] = ".js"
                    child = replace(child, run_as=".js", scanner_cache={})
                following.append(child)
        frontier = following
    return out
