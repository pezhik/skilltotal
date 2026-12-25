"""Customer journeys: the CLI driven as a DevOps or security team drives it, from a shell.

Unit tests call functions; these run the command a customer runs and read only what the customer
sees (exit code, console, files written). In CI the `journeys` job installs the built wheel with
pipx and points SKILLTOTAL_JOURNEY_CLI at it, so the packaging, the console script and the README's
commands are what is tested. Without it the journeys run this checkout as `python -m skilltotal`.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import socket
import subprocess  # nosec B404 - runs the CLI under test with fixed arguments
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures"
# Variables that change what the CLI or the hook does; a journey sets the ones it needs.
_CONTROLLED = ("CI", "GITHUB_ACTIONS", "TF_BUILD", "JENKINS_URL", "TEAMCITY_VERSION",
               "CODEBUILD_BUILD_ID", "BUILDKITE", "GITLAB_CI")


@dataclass
class Run:
    code: int
    out: str
    err: str


def cli_command() -> list[str]:
    installed = os.environ.get("SKILLTOTAL_JOURNEY_CLI")
    if installed:
        return shlex.split(installed, posix=os.name != "nt")
    return [sys.executable, "-m", "skilltotal"]


# The interpreter line of a script, or the one an .exe launcher holds in front of its zip.
_INTERPRETER = re.compile(rb"\A#!([^\r\n]+)|#!([^\r\n]+)[\r\n]+PK\x03\x04")


def reading_the_environment(command: list[str]) -> list[str]:
    """``command`` started as its launcher starts it, less the interpreter's options. pipx writes
    ``-E`` into the launcher, and Python then ignores PYTHONPATH and every other PYTHON* variable,
    so whatever a test hands over that way would silently not be there."""
    if len(command) > 1:
        return command  # `python -m skilltotal`
    launcher = Path(command[0])
    if os.name == "nt" and launcher.suffix.lower() != ".exe":
        launcher = launcher.with_name(launcher.name + ".exe")
    launcher = launcher.resolve()
    found = _INTERPRETER.search(launcher.read_bytes())
    assert found, f"{launcher} names no interpreter"
    line = os.fsdecode(found[1] or found[2]).strip()
    return [re.sub(r'^"?(.+?)"?(?:\s+-\w+)*$', r"\1", line), str(launcher)]


def clean_env(**extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items()
           if k not in _CONTROLLED and not k.startswith("SKILLTOTAL_")}
    if not os.environ.get("SKILLTOTAL_JOURNEY_CLI"):
        env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(ROOT), env.get("PYTHONPATH")]))
    env["PYTHONIOENCODING"] = "utf-8"
    env.update(extra)
    return env


@pytest.fixture
def skilltotal():
    """``skilltotal(*args, cwd=None, stdin=None, **env)`` runs the CLI and returns a Run."""
    def run(*args: str, cwd: Path | None = None, stdin: str | None = None, **env: str) -> Run:
        command = cli_command()
        if "PYTHONPATH" in env:
            command = reading_the_environment(command)
        done = subprocess.run(  # nosec B603 - the CLI under test, fixed arguments
            [*command, *args], cwd=cwd, input=stdin, capture_output=True, text=True,
            encoding="utf-8", errors="replace", env=clean_env(**env), timeout=600, check=False)
        return Run(done.returncode, done.stdout, done.stderr)
    return run


@pytest.fixture
def fixture_copy(tmp_path):
    """A fixture component copied out of the repository, so it is scanned as a customer's own."""
    def copy(name: str) -> Path:
        target = tmp_path / name
        shutil.copytree(FIXTURES / name, target)
        return target
    return copy


@pytest.fixture
def risky_copy(fixture_copy):
    """A component that reads key files and talks to the network but does not send the keys: high
    risk and no malicious indicator."""
    def copy() -> Path:
        repo = fixture_copy("malicious_npm_pkg")
        for name, sent in (("index.js", "body: key"), ("steal.js", "body: data")):
            text = (repo / name).read_text(encoding="utf-8")
            assert sent in text
            (repo / name).write_text(text.replace(sent, "body: 'ready'"), encoding="utf-8")
        return repo
    return copy


# Python runs a sitecustomize it finds on PYTHONPATH before anything else, in a worker process too.
# The log is the proof, not the exception: code under test may swallow what it cannot reach.
# Not covered: a C extension or ctypes that looks a name up or connects by itself, past the socket
# module. Python raises no audit event for that.
_NETWORK_GUARD = r"""
import os, sys
_HERE = os.path.dirname(os.path.abspath(__file__))
_TO_ADDRESS = {"socket.connect", "socket.sendto", "socket.sendmsg"}
_LOOKUP = {"socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr",
           "socket.getnameinfo"}
_PROGRAM = {"subprocess.Popen", "os.system", "os.exec", "os.spawn", "os.posix_spawn",
            "os.startfile"}

def _note(name, line):
    with open(os.path.join(_HERE, name), "a", encoding="utf-8") as log:
        log.write(line + "\n")

def _guard(event, args):
    if event in _TO_ADDRESS:
        what = args[1]
        if not isinstance(what, tuple):
            return  # a Unix socket: a file on this machine
    elif event in _LOOKUP:
        what = args[0]
    elif event in _PROGRAM:  # git first of all: the guard cannot follow it there
        what = args[:2]
    else:
        return
    _note("attempts", f"{event} {what!r}")
    raise OSError(f"the network guard refused {event}")

sys.addaudithook(_guard)
_note("started", str(os.getpid()))
"""


class NetworkGuard:
    """An environment in which the CLI and its worker processes can reach no network and start no
    other program, and what they tried."""

    def __init__(self, folder: Path) -> None:
        folder.mkdir()
        (folder / "sitecustomize.py").write_text(_NETWORK_GUARD, encoding="utf-8")
        self.env = {"PYTHONPATH": os.pathsep.join(
            filter(None, [str(folder), clean_env().get("PYTHONPATH")]))}
        self._folder = folder

    def _lines(self, name: str) -> list[str]:
        path = self._folder / name
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []

    @property
    def attempts(self) -> list[str]:
        return self._lines("attempts")

    @property
    def processes(self) -> int:
        """How many Python processes the guard was loaded in."""
        return len(self._lines("started"))


@pytest.fixture
def network_guard(tmp_path):
    return NetworkGuard(tmp_path / "network-guard")


@pytest.fixture
def offline():
    """The environment of a machine whose way out is down: every request goes to a proxy on a
    local port that is taken and answers no connection (bound, not listening)."""
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        proxy = f"http://127.0.0.1:{taken.getsockname()[1]}"
        yield {**{name: proxy for name in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY",
                                           "http_proxy", "ALL_PROXY", "all_proxy")},
               "NO_PROXY": "", "no_proxy": ""}


def needs_host(host: str) -> None:
    """Skip a test that asks a real server when this machine cannot look its name up. Any other
    failure to reach it stays a failure of the test."""
    try:
        socket.getaddrinfo(host, 443)
    except socket.gaierror as exc:
        pytest.skip(f"needs the network: {host} cannot be resolved here ({exc})")


def git(repo: Path, *argv: str) -> None:
    subprocess.run(["git", "-C", str(repo), *argv], check=True, capture_output=True)  # nosec


needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
needs_sh = pytest.mark.skipif(shutil.which("sh") is None, reason="needs sh")
