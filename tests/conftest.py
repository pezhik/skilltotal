"""Shared pytest fixtures and helpers."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

if os.name == "nt":
    # A program the suite starts from a process without a console (an editor's or an agent's test
    # run) gets a console window of its own, which flashes on the screen: dozens per run. Every
    # child is started with no window unless the code chose a console itself; subprocess and
    # multiprocessing's worker processes both start children through this one call.
    import _winapi

    _CREATE_NO_WINDOW = 0x08000000
    _CHOSE_A_CONSOLE = 0x00000008 | 0x00000010  # DETACHED_PROCESS | CREATE_NEW_CONSOLE
    _create_process = _winapi.CreateProcess

    def _create_process_without_window(app, cmd, proc_attrs, thread_attrs, inherit, flags,
                                       *rest):
        if not flags & (_CHOSE_A_CONSOLE | _CREATE_NO_WINDOW):
            flags |= _CREATE_NO_WINDOW
        return _create_process(app, cmd, proc_attrs, thread_attrs, inherit, flags, *rest)

    _winapi.CreateProcess = _create_process_without_window

from skilltotal.collector import detect_component
from skilltotal.engine import analyze_directory
from skilltotal.models import Report

# The eval corpus and the manual benchmark are data: malicious-looking samples, some of them shaped
# as tests. They are never collected, whatever the command line says: `-o addopts=""` dropped the
# --ignore flags of pyproject.toml and a corpus sample ran as a test (2026-11-22; its host is on
# the reserved .test domain and its file was absent, so nothing left the machine).
collect_ignore = ["eval_corpus", "manual_eval"]


def _sample_folder_named(argv: list[str]) -> str | None:
    """The command-line argument that points into a folder of samples, if any."""
    here = Path(__file__).resolve().parent
    for before, arg in zip(argv, argv[1:], strict=False):
        if arg.startswith("-") or before in ("--ignore", "--ignore-glob", "--deselect"):
            continue
        path = Path(os.path.abspath(arg.split("::")[0]))
        if any(here / d in (path, *path.parents) for d in collect_ignore):
            return arg
    return None


# `collect_ignore` alone does not hold for a folder named on the command line: on 2026-12-22 such a
# run loaded a sample's own conftest.py, which tried to upload the environment (its host is on the
# reserved .invalid domain, so nothing left the machine). Checked while this file loads, because a
# conftest.py further down is loaded, and its hooks run, before any hook here could refuse.
if _named := _sample_folder_named(sys.argv):
    pytest.exit(f"{_named} holds samples, which are data and never run as tests", returncode=4)

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def _outside_ci(monkeypatch):
    """The hook's strict mode follows CI's variables, and this suite itself runs in CI: every test
    starts outside it, and the strict-mode tests set what they need."""
    from skilltotal.cli import HOOK_CI_MARKERS

    for name in (*HOOK_CI_MARKERS, "SKILLTOTAL_STRICT", "SKILLTOTAL_ALLOW_UNCHECKED"):
        monkeypatch.delenv(name, raising=False)
    # The old-rules note follows the calendar: a checkout 91 days after its last ruleset must not
    # start printing an extra stderr line in every scan test. The tests of the note set the date.
    import datetime

    monkeypatch.setattr("skilltotal.cli.RULESET_DATE",
                        datetime.datetime.now(datetime.timezone.utc).date().isoformat())
    # The hook's lockfile lookup is on by default and reaches OSV: the suite never does.
    monkeypatch.setenv("SKILLTOTAL_OSV", "0")
    # A registry or index the machine configures would turn every install the CLI checks into a
    # question (setup-node in CI sets NPM_CONFIG_USERCONFIG): each test starts without one.
    for name in ("NPM_CONFIG_REGISTRY", "NPM_CONFIG_USERCONFIG", "YARN_REGISTRY",
                 "YARN_NPM_REGISTRY_SERVER", "BUN_CONFIG_REGISTRY", "PIP_INDEX_URL",
                 "PIP_EXTRA_INDEX_URL", "PIP_FIND_LINKS", "PIP_CONFIG_FILE", "UV_INDEX_URL",
                 "UV_DEFAULT_INDEX", "UV_EXTRA_INDEX_URL", "UV_INDEX", "UV_FIND_LINKS",
                 "SKILLTOTAL_NPM_REGISTRY", "SKILLTOTAL_PYPI_INDEX", "SKILLTOTAL_REGISTRY_TOKEN"):
        monkeypatch.delenv(name, raising=False)


def analyze_fixture(name: str) -> Report:
    root = FIXTURES / name
    component = detect_component(root, source=str(root))
    return analyze_directory(root, component)


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES


@pytest.fixture
def malicious_npm() -> Report:
    return analyze_fixture("malicious_npm_pkg")


@pytest.fixture
def malicious_py() -> Report:
    return analyze_fixture("malicious_py_pkg")


@pytest.fixture
def mcp_report() -> Report:
    return analyze_fixture("mcp_server")


@pytest.fixture
def prompt_report() -> Report:
    return analyze_fixture("prompt_injection")


@pytest.fixture
def clean_report() -> Report:
    return analyze_fixture("clean_pkg")
