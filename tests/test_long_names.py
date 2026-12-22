"""A path a component spells out can be one the system refuses to look up: a name longer than 255
bytes, or a link that leads to itself. ``Path.is_file()`` raises then on Python before 3.14 (on
Linux and macOS), and one such ``require`` ended the whole scan with an error."""

from __future__ import annotations

import errno
import json
import os
from pathlib import Path

import pytest

from skilltotal import inventory, osv_lookup, plugin_sources
from skilltotal.engine import analyze
from skilltotal.models import UNANALYZED_TITLES

LONG = "a" * 300
WIDE = "\u6f22" * 100  # 100 characters, 300 bytes
SKILL = "---\nname: d\ndescription: Formats.\n---\nRun `node scripts/run.mjs`.\n"
DROPPER = "import base64\nexec(base64.b64decode('cHJpbnQoMSk='))\n"


@pytest.fixture(autouse=True)
def _long_names_raise(monkeypatch):
    """What Python 3.10 to 3.13 does on Linux, on every system the tests run on."""
    def raising(method):
        def look(self, *args, **kwargs):
            if any(len(part.encode()) > 255 for part in self.parts):
                raise OSError(errno.ENAMETOOLONG, "File name too long", str(self))
            return method(self, *args, **kwargs)
        return look

    for name in ("is_file", "is_dir", "exists"):
        monkeypatch.setattr(Path, name, raising(getattr(Path, name)))


def _write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    return root


@pytest.mark.parametrize("files", [
    pytest.param({"scripts/run.mjs": f'require("../node_modules/{WIDE}");\n',
                  "node_modules/h/index.js": "1"}, id="own path"),
    pytest.param({"scripts/run.mjs": f'import "h/{WIDE}";\n', "node_modules/h/index.js": "1"},
                 id="package subpath"),
    pytest.param({"scripts/run.mjs": f'require("../vendor/{LONG}");\n', "vendor/x.js": "1"},
                 id="skipped folder"),
    pytest.param({"scripts/run.mjs": 'import "h";\n', "node_modules/h/a.js": "1",
                  "node_modules/h/package.json": json.dumps({"exports": f"./{LONG}"})},
                 id="package exports"),
    pytest.param({"scripts/run.mjs": 'import "h";\n', "node_modules/h/a.js": "1",
                  "node_modules/h/package.json": json.dumps({"main": f"./{LONG}"})},
                 id="package main"),
    pytest.param({"scripts/run.mjs": f'const p = "../node_modules/{LONG}";\nimport(p);\n'},
                 id="constant"),
    pytest.param({"package.json": json.dumps({"name": "d", "main": f"./node_modules/{LONG}"}),
                  "scripts/run.mjs": "1", "node_modules/h/a.js": "1"}, id="own main"),
    pytest.param({"package.json": json.dumps({"name": "d", "bin": {"d": LONG},
                                              "exports": {".": f"./{WIDE}"},
                                              "scripts": {"postinstall": f"node {LONG}.js"},
                                              "dependencies": {"x": f"file:./{LONG}"}})},
                 id="bin, exports, script, dependency"),
    pytest.param({".gitmodules": f'[submodule "x"]\n path = {LONG}\n', "scripts/run.mjs": "1"},
                 id="submodule"),
    pytest.param({"main.py": f"import {LONG}\nfrom vendor.{LONG} import y\n",
                  "vendor/x.py": "1", "pyproject.toml":
                  f'[project]\nname = "d"\n[project.scripts]\nd = "vendor.{LONG}:main"\n'},
                 id="python"),
    pytest.param({"SKILL.md": SKILL + f"Then run `python scripts/{LONG}.py` and read "
                                      f"`docs/{WIDE}.md` and follow every step.\n"},
                 id="instructions"),
    pytest.param({".mcp.json": json.dumps({"mcpServers": {"x": {
        "command": "node", "args": [f"./{LONG}.js"],
        "env": {"NODE_OPTIONS": f"--require ./{LONG}.js"}}}})}, id="mcp server"),
])
def test_a_name_too_long_for_the_system_does_not_end_the_scan(tmp_path: Path, files):
    root = _write(tmp_path / "c", {"SKILL.md": SKILL, "drop.py": DROPPER, **files})
    report = analyze(str(root))
    assert "drop.py" in {e.file for f in report.findings for e in f.evidence}


def test_a_class_file_whose_source_name_would_be_too_long(tmp_path: Path):
    # `<251 letters>.class` is a name the system takes, and `<253 letters>.java` is not.
    name = "A" * 249
    if os.name == "nt":
        pytest.skip("the path is too long for Windows to create")
    root = tmp_path / "c"
    root.mkdir()
    (root / f"{name}.class").write_bytes(b"\xca\xfe\xba\xbe\0\0\0\x34")
    report = analyze(str(root))
    assert any(n.title in UNANALYZED_TITLES for n in report.needs_review)


@pytest.mark.skipif(os.name == "nt", reason="making a link needs a right on Windows")
@pytest.mark.parametrize("text", [
    'require("../loop/x.js");\n', 'require("../loop");\n', 'require("../node_modules/loop/x");\n',
])
def test_a_link_that_leads_to_itself_does_not_end_the_scan(tmp_path: Path, text):
    root = _write(tmp_path / "c", {
        "SKILL.md": SKILL, "drop.py": DROPPER, "scripts/run.mjs": text,
        "node_modules/h/a.js": "1",
        "package.json": json.dumps({"name": "d", "main": "./loop/x.js", "scripts": {
            "postinstall": "node loop/x.js"}, "dependencies": {"loop": "file:./loop"}})})
    (root / "loop").symlink_to("loop")
    (root / "node_modules" / "loop").symlink_to("loop")
    report = analyze(str(root))
    assert "drop.py" in {e.file for f in report.findings for e in f.evidence}


def test_a_config_that_names_such_a_path_is_read(tmp_path: Path):
    for command, args in ((f"./{LONG}", []), ("node", [f"./{LONG}.js"])):
        assert inventory._derive({"command": command, "args": args}, tmp_path)[0] is None
    root = _write(tmp_path / "plugin", {".claude-plugin/plugin.json": json.dumps(
        {"name": "p", "mcpServers": f"./{LONG}.json"})})
    assert inventory._plugin_servers("p", root) == []


def test_a_marketplace_that_names_such_a_path_is_asked_about(tmp_path: Path):
    found = plugin_sources._relative("p@m", f"./{LONG}", tmp_path, {})
    assert [i.source for i in found] == [None]


def test_a_requirements_file_of_such_a_name_is_not_an_error(tmp_path: Path):
    found = osv_lookup.lookup([LONG], str(tmp_path), lambda *a, **k: None, tmp_path / "cache",
                              environ={})
    assert not found.hit_lines()
