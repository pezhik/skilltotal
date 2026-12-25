"""Everything a person can type or set has a test that fails when it stops working.

`tests/stories.txt` names that test for each command, option, Action input and MCP tool. Something
new fails here until its author writes the test and the line, where the reviewer sees the choice.
"""

from __future__ import annotations

import argparse
import ast
import re
from collections.abc import Iterator
from pathlib import Path

from skilltotal.cli import build_parser
from skilltotal.mcp_server import TOOLS

ROOT = Path(__file__).resolve().parent.parent
# Surfaces written `= none: <reason>`. It may only go down.
WITHOUT_A_TEST = 4


def _commands(parser: argparse.ArgumentParser, path: str = "") -> Iterator[str]:
    subs = [a for a in parser._actions if isinstance(a, argparse._SubParsersAction)]
    if path and not subs:
        yield path.strip()
    for action in parser._actions:
        if action in subs:
            for name, command in action.choices.items():
                yield from _commands(command, f"{path} {name}")
        elif action.option_strings and action.help != argparse.SUPPRESS \
                and not isinstance(action, argparse._HelpAction):
            yield f"{path} {action.option_strings[-1]}".strip()


def _surfaces() -> set[str]:
    inputs = (ROOT / "action.yml").read_text(encoding="utf-8").split("\ninputs:\n", 1)[1]
    inputs = re.split(r"^\S", inputs, maxsplit=1, flags=re.M)[0]
    return {*_commands(build_parser()),
            *(f"action {name}" for name in re.findall(r"^  ([\w-]+):", inputs, re.M)),
            *(f"mcp {tool['name']}" for tool in TOOLS)}


def _stories() -> dict[str, str]:
    lines = (ROOT / "tests" / "stories.txt").read_text(encoding="utf-8").splitlines()
    pairs = [line.split(" = ", 1) for line in lines if line and not line.startswith("#")]
    stories = {surface: test for surface, test in pairs}
    assert len(stories) == len(pairs), "a surface has two lines"
    return stories


def test_every_surface_has_a_story():
    surfaces, stories = _surfaces(), _stories()
    assert {"scan --json", "watch --quiet", "action fail-on", "mcp scan_component"} <= surfaces
    assert sorted(surfaces - stories.keys()) == [], "no line in tests/stories.txt"
    assert sorted(stories.keys() - surfaces) == [], "tests/stories.txt names what is gone"


def test_every_story_names_a_test_that_exists():
    without = []
    for surface, test in _stories().items():
        if test.startswith("none: "):
            without.append(surface)
            continue
        file, _, name = test.partition("::")
        path = ROOT / file
        assert path.is_file(), f"{surface}: no file {file}"
        names = {node.name for node in ast.parse(path.read_text(encoding="utf-8")).body
                 if isinstance(node, ast.FunctionDef)}
        assert name.startswith("test_") and name in names, f"{surface}: no test {test}"
    assert len(without) == WITHOUT_A_TEST, without
