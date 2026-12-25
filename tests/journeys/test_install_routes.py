"""The README's other ways to install, each up to a first scan and a failing gate.

The rest of the journeys run the pipx install. Here the same wheel goes through venv and pip,
`uv tool install` and `npx`. The CI `journeys` job names it in SKILLTOTAL_JOURNEY_WHEEL on Linux,
Windows and macOS; without that nothing here runs. With it, a missing uv or npx is a failure.
Nothing is downloaded: the wheel has no dependencies and the npm package is packed here.
"""

from __future__ import annotations

import os
import shutil
import subprocess  # nosec B404 - runs the installers and the CLI with fixed arguments
import sys
from pathlib import Path

import pytest

from skilltotal import __version__
from tests.journeys.conftest import FIXTURES, ROOT, clean_env

WHEEL = os.environ.get("SKILLTOTAL_JOURNEY_WHEEL")
pytestmark = pytest.mark.skipif(not WHEEL, reason="needs a wheel; the CI journeys job builds one")
SCRIPTS = "Scripts" if os.name == "nt" else "bin"


def _run(*command: str | Path, cwd: Path, **env: str) -> subprocess.CompletedProcess:
    # Without PYTHONPATH: the installed copy answers, not this checkout.
    base = {k: v for k, v in clean_env().items() if k != "PYTHONPATH"}
    return subprocess.run(  # nosec B603 - fixed arguments
        [str(part) for part in command], cwd=cwd, env={**base, **env}, capture_output=True,
        text=True, encoding="utf-8", errors="replace", timeout=300, check=False)


def _tool(name: str) -> str:
    found = shutil.which(name)
    assert found, f"{name} is not on PATH"
    return found


def _first_minutes(*command: str | Path, cwd: Path, **env: str) -> None:
    """The version that was installed, a first scan that reports, and a gate that fails."""
    version = _run(*command, "--version", cwd=cwd, **env)
    assert version.returncode == 0, version.stdout + version.stderr
    assert version.stdout.split()[:2] == ["skilltotal", __version__]
    risky = FIXTURES / "malicious_npm_pkg"
    scan = _run(*command, "scan", risky, cwd=cwd, **env)
    assert scan.returncode == 0, scan.stdout + scan.stderr
    assert "Found at  : " in scan.stdout
    assert _run(*command, "scan", risky, "--fail-on", "high", cwd=cwd, **env).returncode == 2


@pytest.fixture(scope="module")
def venv(tmp_path_factory) -> Path:
    """The programs folder of a virtual environment made and filled as Quick start says."""
    home = tmp_path_factory.mktemp("home")
    made = _run(sys.executable, "-m", "venv", home / "skilltotal-env", cwd=home)
    assert made.returncode == 0, made.stderr
    programs = home / "skilltotal-env" / SCRIPTS
    installed = _run(programs / "pip", "install", "--no-index", Path(WHEEL).resolve(), cwd=home)
    assert installed.returncode == 0, installed.stdout + installed.stderr
    return programs


def test_venv_and_pip(venv, tmp_path):
    _first_minutes(venv / "skilltotal", cwd=tmp_path)


def test_uv_tool_install(tmp_path):
    folders = {"UV_TOOL_DIR": str(tmp_path / "tools"), "UV_TOOL_BIN_DIR": str(tmp_path / "bin"),
               "UV_CACHE_DIR": str(tmp_path / "cache")}
    installed = _run(_tool("uv"), "tool", "install", Path(WHEEL).resolve(), cwd=tmp_path,
                     UV_OFFLINE="1", UV_PYTHON=sys.executable, **folders)
    assert installed.returncode == 0, installed.stdout + installed.stderr
    _first_minutes(tmp_path / "bin" / "skilltotal", cwd=tmp_path)


def test_npx(venv, tmp_path):
    """The npm package from this checkout, started by npx itself. uvx and pipx are kept off PATH:
    the package would have them fetch its own version from PyPI, where a release commit's is not
    yet."""
    npm, npx = _tool("npm"), _tool("npx")
    system = [r"C:\Windows\System32"] if os.name == "nt" else ["/usr/bin", "/bin"]
    env = {"PATH": os.pathsep.join([str(venv), str(Path(npx).parent), *system]),
           "npm_config_cache": str(tmp_path / "cache"), "npm_config_offline": "true",
           "npm_config_update_notifier": "false"}
    for runner in ("uvx", "pipx"):
        found = shutil.which(runner, path=env["PATH"])
        assert found is None, f"{found} is on the reduced PATH: npx would test the PyPI release"
    packed = _run(npm, "pack", ROOT / "npm", "--pack-destination", tmp_path, cwd=tmp_path, **env)
    assert packed.returncode == 0, packed.stderr
    (package,) = tmp_path.glob("skilltotal-*.tgz")
    _first_minutes(npx, "-y", f"--package={package}", "--", "skilltotal", cwd=tmp_path, **env)
