"""The eval corpus is data, never tests, whatever the pytest command line says (2026-11-22)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent


def test_conftest_keeps_the_corpus_and_the_benchmark_out_of_collection(request):
    # pytest loaded tests/conftest.py itself; read the list from the module it loaded.
    conftest = request.config.pluginmanager.get_plugin(str(TESTS / "conftest.py"))
    assert conftest is not None
    assert {"eval_corpus", "manual_eval"} <= set(conftest.collect_ignore)


def test_the_corpus_does_hold_files_shaped_as_tests():
    # Why the guard exists: without it these would run as tests.
    shaped = [p for p in (TESTS / "eval_corpus").rglob("test_*.py")]
    assert shaped, "no corpus sample is shaped as a test; the guard above may be dropped"


def _harmless_sample() -> Path:
    """A sample folder with no Python in it, so a broken guard has nothing to run here."""
    for skill in sorted((TESTS / "eval_corpus" / "negative").rglob("SKILL.md")):
        if not any(skill.parent.rglob("*.py")):
            return skill.parent
    raise AssertionError("no sample without Python")


@pytest.mark.parametrize("extra", [[], ["-o", "addopts="], ["-p", "no:cacheprovider"]])
def test_a_sample_folder_named_on_the_command_line_stops_the_run(extra):
    run = subprocess.run([sys.executable, "-m", "pytest", *extra, str(_harmless_sample())],
                         cwd=TESTS.parent, capture_output=True, text=True, timeout=120, check=False)
    assert run.returncode == 4, run.stdout + run.stderr
    assert "never run as tests" in run.stdout + run.stderr


def test_the_usual_command_lines_are_not_stopped(request):
    conftest = request.config.pluginmanager.get_plugin(str(TESTS / "conftest.py"))
    named = conftest._sample_folder_named
    corpus = str(TESTS / "eval_corpus")
    assert named(["pytest", corpus]) == corpus
    assert named(["pytest", "-q", corpus + "/x/test_a.py::test_b"])
    for line in (["pytest"], ["pytest", str(TESTS)], ["pytest", "--ignore", corpus],
                 ["pytest", f"--ignore={corpus}"], ["pytest", str(TESTS / "test_scoring.py")]):
        assert named(line) is None, line
