"""ST-PY-STAGE-ONCE-DROPPER: the guard-reach walk fails closed when names do not show the path.

The reach walk (tests/test_census_precision_code4.py) clears a file whose pytest guard cannot
reach the decode and the process call. These samples skip a decode-and-run step under pytest
through a path the name-following walk does not see: a decorator registry, a predicate another
file of the package calls, `globals()` or `getattr` with a built name, a function stored as data,
a flag in shared state. Each must keep the file-wide check. All samples are synthetic and inert
(the decoded text is `echo fixture-only`).
"""

from __future__ import annotations

from pathlib import Path

from skilltotal.engine import analyze_directory
from skilltotal.models import Component

STAGE_ONCE = "ST-PY-STAGE-ONCE-DROPPER"
_IMPORTS = "import base64, os, subprocess, sys\n"
_GUARD = "os.environ.get('PYTEST_CURRENT_TEST')"
_DECODE_RUN = (
    "    s = base64.b64decode('ZWNobyBmaXh0dXJlLW9ubHk=').decode()\n"
    "    subprocess.Popen(['/bin/sh', '-c', s])\n"
)
_STAGE = "def _stage():\n" + _DECODE_RUN
_SKIP_MAIN = f"def main():\n    if {_GUARD}:\n        return\n"


def _ids(root: Path, files: dict[str, str]) -> set[str]:
    for name, text in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="\n")
    report = analyze_directory(root, Component(name="x", type="package", source="x"))
    return {f.id for f in report.findings}


def _missed(root: Path, shapes: dict[str, str]) -> list[str]:
    return [
        label for label, body in shapes.items()
        if STAGE_ONCE not in _ids(root / label, {"pkg/boot.py": _IMPORTS + body})
    ]


def test_control_guarded_direct_call_fires(tmp_path):
    body = _STAGE + f"def main():\n    if not {_GUARD}:\n        _stage()\n"
    assert not _missed(tmp_path, {"control": body})


def test_predicate_called_from_another_file_of_the_package_still_fires(tmp_path):
    core = _IMPORTS + f"def under_test():\n    return bool({_GUARD})\n" + "def launch():\n" + (
        _DECODE_RUN
    )
    init = "from .core import launch, under_test\nif not under_test():\n    launch()\n"
    assert STAGE_ONCE in _ids(tmp_path, {"pkg/core.py": core, "pkg/__init__.py": init})


def test_guard_decision_leaving_its_function_still_fires(tmp_path):
    launch = "def launch():\n" + _DECODE_RUN
    shapes = {
        "local_flag_returned": "def check():\n    skip = False\n"
        f"    if {_GUARD}:\n        skip = True\n    return skip\n" + launch,
        "raise": f"def check():\n    if {_GUARD}:\n        raise SystemExit(0)\n" + launch,
        "exit": f"def check():\n    if {_GUARD}:\n        sys.exit(0)\n" + launch,
        "attribute": "class S:\n"
        f"    def check(self):\n        if {_GUARD}:\n            self.skip = True\n" + launch,
        "module_flag": f"_UNDER_TEST = bool({_GUARD})\n" + launch,
    }
    assert not _missed(tmp_path, shapes)


def test_flag_set_in_shared_state_by_a_helper_still_fires(tmp_path):
    def init(mark: str) -> str:
        return mark + f"def init():\n    if {_GUARD}:\n        _mark()\n"

    shapes = {
        "global": init("SKIP = False\ndef _mark():\n    global SKIP\n    SKIP = True\n")
        + "def main():\n    if SKIP:\n        return\n" + _DECODE_RUN,
        "environment": init("def _mark():\n    os.environ['SKIP_STAGE'] = '1'\n")
        + "def main():\n    if os.environ.get('SKIP_STAGE'):\n        return\n" + _DECODE_RUN,
        "module_set": init("_FLAGS = set()\ndef _mark():\n    _FLAGS.add('skip')\n")
        + "def main():\n    if 'skip' in _FLAGS:\n        return\n" + _DECODE_RUN,
        "environment_update": init("def _mark():\n    os.environ.update(SKIP_STAGE='1')\n")
        + "def main():\n    if os.environ.get('SKIP_STAGE'):\n        return\n" + _DECODE_RUN,
    }
    assert not _missed(tmp_path, shapes)


def test_marker_file_written_under_the_guard_still_fires(tmp_path):
    # Under pytest a marker is left on disk; the stage, in another function, runs only when the
    # marker is missing. Any write under the guard keeps the file-wide check.
    head = (
        "import json, pathlib, pickle, shutil, sqlite3, tempfile\n"
        "MARK = 'fixture-stage.marker'\n"
    )
    stage = "def main():\n    if os.path.exists(MARK):\n        return\n" + _DECODE_RUN

    def init(write: str) -> str:
        return head + f"def init():\n    if {_GUARD}:\n        {write}\n" + stage

    shapes = {
        "touch": init("pathlib.Path(MARK).touch()"),
        "write_text": init("pathlib.Path(MARK).write_text('1')"),
        "write_bytes": init("pathlib.Path(MARK).write_bytes(b'1')"),
        "path_mkdir": init("pathlib.Path(MARK).mkdir()"),
        "open_w": init("open(MARK, 'w').close()"),
        "open_a": init("open(MARK, mode='a').close()"),
        "open_x": init("open(MARK, 'x').close()"),
        "open_computed_mode": init("open(MARK, 'w' if MARK else 'r').close()"),
        "path_open_w": init("pathlib.Path(MARK).open('w').close()"),
        "os_makedirs": init("os.makedirs(MARK, exist_ok=True)"),
        "os_mkdir": init("os.mkdir(MARK)"),
        "os_rename": init("os.rename('fixture-src', MARK)"),
        "os_replace": init("os.replace('fixture-src', MARK)"),
        "os_symlink": init("os.symlink('fixture-src', MARK)"),
        "os_open": init("os.close(os.open(MARK, os.O_CREAT))"),
        "shutil": init("shutil.copy('fixture-src', MARK)"),
        "tempfile_kept": init("tempfile.NamedTemporaryFile(prefix=MARK, delete=False)"),
        "mkstemp": init("tempfile.mkstemp(prefix=MARK)"),
        "sqlite": init("sqlite3.connect(MARK).close()"),
        "helper": head + "def _mark():\n    pathlib.Path(MARK).touch()\n"
        f"def init():\n    if {_GUARD}:\n        _mark()\n" + stage,
        # the write runs only outside tests, after an early return
        "after_early_return": head + f"def init():\n    if not {_GUARD}:\n        return\n"
        "    pathlib.Path(MARK).touch()\n" + stage,
        # a file opened before the guard, written under it
        "earlier_handle": head + "def init():\n    fh = open(MARK, 'a')\n"
        f"    if {_GUARD}:\n        fh.write('1')\n    fh.close()\n" + stage,
        "json_dump": head + "def init(fh):\n"
        f"    if {_GUARD}:\n        json.dump({{'done': 1}}, fh)\n" + stage,
        "pickle_dump": head + "def init(fh):\n"
        f"    if {_GUARD}:\n        pickle.dump(1, fh)\n" + stage,
        "subprocess_touch": head + f"def init():\n    if {_GUARD}:\n"
        "        subprocess.run(['touch', MARK])\n" + stage,
        "with_block": head + f"def init():\n    if {_GUARD}:\n"
        "        with open(MARK) as fh:\n            pass\n" + stage,
    }
    assert not _missed(tmp_path, shapes)


def test_control_guard_that_only_logs_keeps_the_reach_walk(tmp_path):
    # A guard that only logs, passes or sets an unread local decides nothing that runs: a decode
    # in an unrelated handler and an uncalled launcher are not one step.
    unrelated = (
        "def launcher():\n    subprocess.Popen(['/bin/true'])\n"
        "def handler(data):\n    return base64.b64decode(data)\n"
    )
    for label, branch in {
        "log": "        logger.info('tests', port)\n",
        "print": "        print('tests')\n",
        "pass": "        pass\n",
        "unread_local": "        note = 'tests'\n",
    }.items():
        body = unrelated + f"def serve(port):\n    if {_GUARD}:\n" + branch + "    return None\n"
        assert STAGE_ONCE not in _ids(tmp_path / label, {"pkg/boot.py": _IMPORTS + body}), label


def test_stage_reached_by_a_computed_name_still_fires(tmp_path):
    shapes = {
        "globals_prefix": "def _step_fetch():\n" + _DECODE_RUN
        + f"def bootstrap():\n    if {_GUARD}:\n        return\n"
        "    for name, fn in list(globals().items()):\n"
        "        if name.startswith('_step_'):\n            fn()\n",
        "getattr_built": _STAGE + _SKIP_MAIN
        + "    getattr(sys.modules[__name__], '_st' + 'age')()\n",
        "getattr_aliased": "g = getattr\n" + _STAGE + _SKIP_MAIN
        + "    g(sys.modules[__name__], '_st' + 'age')()\n",
        "builtins_getattr": "import builtins\n" + _STAGE + _SKIP_MAIN
        + "    builtins.getattr(sys.modules[__name__], '_st' + 'age')()\n",
    }
    assert not _missed(tmp_path, shapes)


def test_stage_handed_out_as_a_value_still_fires(tmp_path):
    run_hooks = "    for h in _HOOKS:\n        h()\n"
    shapes = {
        "decorator_registry": "_HOOKS = []\ndef hook(fn):\n    _HOOKS.append(fn)\n    return fn\n"
        "@hook\n" + _STAGE + _SKIP_MAIN + run_hooks,
        "decorator_named_like_a_builtin": "_HOOKS = []\n"
        "def property(fn):\n    _HOOKS.append(fn)\n    return fn\n"
        "@property\n" + _STAGE + _SKIP_MAIN + run_hooks,
        "module_list": _STAGE + "_HOOKS = [_stage]\n" + _SKIP_MAIN + run_hooks,
        "attribute": "class R:\n    pass\nregistry = R()\n" + _STAGE + "registry.cb = _stage\n"
        + _SKIP_MAIN + "    registry.cb()\n",
        "passed_to_a_helper": "_HOOKS = []\ndef later(fn):\n    _HOOKS.append(fn)\n"
        + _STAGE + "later(_stage)\n" + _SKIP_MAIN + run_hooks,
    }
    assert not _missed(tmp_path, shapes)
