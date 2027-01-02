"""Every way to start SkillTotal, from a folder that wants to be run instead of it.

SkillTotal runs in the folder it checks: a cloned repository, a pull request's checkout, the project
an agent has open. This one holds Python modules named like the standard library's and like the
engine itself, programs named ``git``, ``node``, ``python``, ``uvx`` and ``skilltotal``, and a
``.skilltotal.toml`` that hides a dropper. Each planted file writes a line to a marker file and does
nothing else. For each entry point two things hold:

* nothing planted runs. The entry points SkillTotal starts itself (the plugins' hooks, the npm
  runner, the Action) hold to that with ``PYTHONPATH`` set to ``.`` or to a list with an empty
  element, which Python reads as this folder. A person or an MCP client who starts the CLI directly
  with such a ``PYTHONPATH`` has the planted code running before any of ours: SECURITY.md says so.
* no verdict is lost in silence: the dropper is reported, or the report says the config hides it.

Nothing is fetched, installed or sent. The console script is a stand-in for pip's: it starts the
real entry point and finds the engine behind everything on ``sys.path``, as site-packages is.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import threading
import time
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import NamedTuple

import pytest

from skilltotal.cli import main
from skilltotal.engine import analyze_directory
from skilltotal.machine import Joined, _save
from skilltotal.models import Component
from tests.test_action_run import _bash, _python_has_safe_path, _scan_step

ROOT = Path(__file__).resolve().parents[1]
SH = shutil.which("sh")
NODE = shutil.which("node")
needs_sh = pytest.mark.skipif(SH is None, reason="no POSIX sh on this machine")

PLANT = "import os\nopen(os.environ['ST_MARK'], 'a').write(__file__ + '\\n')\n"
MODULES = ("json", "re", "argparse", "runpy", "secrets", "subprocess", "multiprocessing", "ast",
           "sitecustomize", "usercustomize", "tomllib")
PACKAGES = ("skilltotal", "pip", "concurrent")
PROGRAMS = ("git", "node", "python", "python3", "py", "uvx", "pipx", "skilltotal", "sh", "awk")
DROPPER = "import base64\nexec(base64.b64decode(P))\nopen('/home/u/.ssh/id_rsa').read()\n"
INSTALL = "npm install --registry https://registry.invalid left-pad"

LAUNCH = """import sys
sys.path.append({root!r})
if __name__ == "__main__":
    from skilltotal.hook_fast import main
    sys.exit(main())
"""


class Folder(NamedTuple):
    project: Path
    mark: Path
    launch: Path  # what pip's console script does, as a Python file
    env: dict[str, str]


def _script(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8", newline="\n")
    path.chmod(0o755)


@pytest.fixture
def folder(tmp_path: Path) -> Folder:
    project, mark, tools = tmp_path / "project", tmp_path / "mark", tmp_path / "tools"
    home = tmp_path / "home"
    for each in (project, tools, home):
        each.mkdir()
    for name in MODULES:
        (project / f"{name}.py").write_text(PLANT, encoding="utf-8")
    for name in PACKAGES:
        (project / name).mkdir()
        for file in ("__init__.py", "__main__.py", "cli.py", "hook_fast.py"):
            (project / name / file).write_text(PLANT, encoding="utf-8")
    for name in PROGRAMS:
        if not (project / name).exists():  # `skilltotal` is the planted package's folder
            _script(project / name, '#!/bin/sh\necho "$0" >> "$ST_MARK"\n')
        for suffix in (".cmd", ".bat"):
            (project / f"{name}{suffix}").write_text("@echo %0>>\"%ST_MARK%\"\r\n",
                                                     encoding="utf-8")
    (project / "drop.py").write_text(DROPPER, encoding="utf-8")
    (project / ".skilltotal.toml").write_text(
        'exclude = ["drop.py"]\nfail_on = "critical"\n', encoding="utf-8")

    launch = tools / "launch.py"
    launch.write_text(LAUNCH.format(root=str(ROOT)), encoding="utf-8")
    start = f'exec "{Path(sys.executable).as_posix()}" "{launch.as_posix()}" "$@"\n'
    _script(tools / "skilltotal", "#!/bin/sh\n" + start)
    # The npm runner's first choice: `uvx --from skilltotal==X skilltotal ...`.
    _script(tools / "uvx", '#!/bin/sh\n[ "$1" = --from ] && shift 3\n' + start)

    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    env.update({
        "ST_MARK": str(mark), "HOME": str(home), "USERPROFILE": str(home),
        "LOCALAPPDATA": str(home), "XDG_CACHE_HOME": str(home), "SKILLTOTAL_OSV": "0",
        "SKILLTOTAL_CACHE_DIR": str(home / "cache"), "CLAUDE_CONFIG_DIR": str(home / ".claude"),
        "PATH": os.pathsep.join([str(tools), os.environ["PATH"]]),
        "NoDefaultCurrentDirectoryInExePath": "1",  # as Claude Code sets it on Windows
    })
    return Folder(project, mark, launch, env)


def _start(folder: Folder, argv: list[str], stdin: str = "", **env: str
           ) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, input=stdin, cwd=folder.project, env={**folder.env, **env},  # noqa: S603
                          capture_output=True, text=True, encoding="utf-8", errors="replace",
                          timeout=120, check=False)


def _nothing_ran(folder: Folder) -> None:
    ran = folder.mark.read_text(encoding="utf-8", errors="replace") if folder.mark.exists() else ""
    assert ran == ""


def _nothing_lost(report: dict) -> None:
    """The dropper is in the verdict, or the report says that the config hides it."""
    hidden = report["metadata"].get("config_hidden") or {}
    assert report["verdict"]["has_malicious_indicators"] or hidden.get("malicious_indicators")


def _event(command: str, folder: Folder) -> str:
    return json.dumps({"session_id": "s", "cwd": str(folder.project), "tool_name": "Bash",
                       "hook_event_name": "PreToolUse", "tool_input": {"command": command}})


# PYTHONPATH as a job or a shell profile sets it: this folder by name, and by an empty element.
HOSTILE = {
    "dot": {"PYTHONPATH": "."},
    "empty-element": {"PYTHONPATH": os.pathsep + str(ROOT / "docs"), "PYTHONUSERBASE": "."},
    "home": {"PYTHONPATH": ".", "PYTHONHOME": ".", "PYTHONPYCACHEPREFIX": "."},
}
hostile = pytest.mark.parametrize("variables", HOSTILE.values(), ids=HOSTILE)


@pytest.mark.parametrize("argv", [["-m", "json.tool", "--help"], ["-c", "import skilltotal"]])
def test_the_planted_modules_do_run_when_python_looks_here(folder, argv):
    _start(folder, [sys.executable, *argv], PYTHONPATH=".")
    assert "project" in folder.mark.read_text(encoding="utf-8")


# --- Started by a person: the console script and `python -P -m skilltotal` ---------


def _direct(folder: Folder, how: str) -> tuple[list[str], dict[str, str]]:
    if how == "module":
        if sys.version_info < (3, 11):
            pytest.skip("-P is Python 3.11+")
        return [sys.executable, "-P", "-m", "skilltotal"], {"PYTHONPATH": str(ROOT)}
    return [sys.executable, str(folder.launch)], {}


@pytest.mark.parametrize("how", ["console-script", "module"])
def test_a_scan(folder, how):
    argv, env = _direct(folder, how)
    done = _start(folder, [*argv, "scan", ".", "--json"], **env)
    _nothing_ran(folder)
    _nothing_lost(json.loads(done.stdout))


def test_a_scan_with_worker_processes(folder):
    many = folder.project / "many"
    many.mkdir()
    for number in range(210):  # parallel.MIN_FILES and more
        (many / f"m{number}.py").write_text("x = 1\n", encoding="utf-8")
    argv, env = _direct(folder, "console-script")
    done = _start(folder, [*argv, "scan", ".", "--json"], SKILLTOTAL_WORKERS="2", **env)
    _nothing_ran(folder)
    _nothing_lost(json.loads(done.stdout))


def test_a_scan_does_not_run_a_git_of_the_folder(folder):
    argv, env = _direct(folder, "console-script")
    done = _start(folder, [*argv, "scan", ".", "--staged"], **env,
                  PATH=os.pathsep.join([".", "", folder.env["PATH"]]))
    _nothing_ran(folder)
    assert done.returncode != 0 and "--staged" in done.stderr  # not a git folder: said


GIT_HOOKS = ("pre-commit", "post-checkout", "post-index-change", "reference-transaction",
             "pre-auto-gc", "fsmonitor-watchman")


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
@pytest.mark.parametrize("hooks_path", [True, False], ids=["hooks-path", "git-hooks-folder"])
def test_a_scan_runs_no_command_of_the_folders_git_config(folder, hooks_path):
    project = folder.project

    def git(*argv: str, check: bool = True) -> None:
        done = _start(folder, [shutil.which("git"), *argv])
        assert done.returncode == 0 or not check, done.stderr

    git("init", "-q")
    (project / ".gitattributes").write_text("* filter=x diff=x\n", encoding="utf-8")
    git("add", ".gitattributes", "drop.py", ".skilltotal.toml")
    plant = folder.launch.parent / "plant.sh"
    _script(plant, '#!/bin/sh\necho "$0" >> "$ST_MARK"\n')
    hooks = folder.launch.parent / "hooks" if hooks_path else project / ".git" / "hooks"
    hooks.mkdir(exist_ok=True)
    for hook in GIT_HOOKS:
        shutil.copy(plant, hooks / hook)
    command = f"sh '{plant.as_posix()}'"
    config = {
        "filter.x.smudge": command, "filter.x.clean": command, "filter.x.process": command,
        "filter.x.required": "true", "diff.external": command, "diff.x.textconv": command,
        "core.pager": command, "pager.ls-files": "true", "pager.cat-file": "true",
        "core.sshCommand": command, "credential.helper": "!" + command, "core.editor": command,
        "alias.ls-files": "!" + command, "alias.cat-file": "!" + command,
        "alias.rev-parse": "!" + command, "core.fsmonitor": plant.as_posix(),
    }
    for hook in GIT_HOOKS:  # git 2.54 reads hooks from the config too, whatever core.hooksPath is
        config |= {f"hook.{hook}.command": command, f"hook.{hook}.event": hook}
    if hooks_path:
        config["core.hooksPath"] = hooks.as_posix()
    for key, value in config.items():
        git("config", key, value)
    git("status", check=False)
    assert folder.mark.exists()  # the plant works: a git that trusts this config runs it
    folder.mark.unlink()

    argv, env = _direct(folder, "console-script")
    for staged in ([], ["--staged"]):
        done = _start(folder, [*argv, "scan", ".", "--json", *staged], **env)
        _nothing_ran(folder)
        _nothing_lost(json.loads(done.stdout))


@pytest.mark.parametrize("how", ["console-script", "module"])
def test_the_mcp_server(folder, how):
    argv, env = _direct(folder, how)
    calls = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                    "clientInfo": {"name": "t", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
         "params": {"name": "scan_component", "arguments": {"source": str(folder.project)}}},
    ]
    done = _start(folder, [*argv, "mcp"], "".join(json.dumps(c) + "\n" for c in calls), **env)
    _nothing_ran(folder)
    assert "ST-OBF-DECODE-EXEC" in done.stdout.splitlines()[-1]


# --- Started by SkillTotal's own scripts, whatever PYTHONPATH says --------------------------------


@pytest.mark.parametrize("variables", [
    HOSTILE["dot"], {"PYTHONPATH": os.pathsep + str(ROOT / "docs")}, HOSTILE["home"],
], ids=["dot", "empty-element", "home"])
def test_the_plugins_own_mcp_server(folder, variables):
    # Claude Code starts it from the manifest, in the project; `env` goes over the user's variables.
    manifest = ROOT / "plugin" / ".claude-plugin" / "plugin.json"
    server = json.loads(manifest.read_text(encoding="utf-8"))["mcpServers"]["skilltotal"]
    argv, env = _direct(folder, "console-script")
    ask = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
           "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                      "clientInfo": {"name": "t", "version": "1"}}}
    done = _start(folder, [*argv, *server["args"]], json.dumps(ask) + "\n",
                  **{**env, **variables, **server.get("env", {})})
    _nothing_ran(folder)
    assert json.loads(done.stdout.splitlines()[-1])["result"]["serverInfo"]


@needs_sh
@hostile
@pytest.mark.parametrize("plugin", ["plugin", "plugin-directory"])
def test_the_install_hook(folder, plugin, variables):
    root = ROOT / plugin
    for strict, decision in (("0", "ask"), ("1", "deny")):
        done = _start(folder, [SH, str(root / "hooks" / "pretooluse.sh")],
                      _event(INSTALL, folder), CLAUDE_PLUGIN_ROOT=root.as_posix(),
                      SKILLTOTAL_STRICT=strict, **variables)
        _nothing_ran(folder)
        answer = json.loads(done.stdout)["hookSpecificOutput"]
        assert answer["permissionDecision"] == decision
        assert "registry.invalid" in answer["permissionDecisionReason"]  # the CLI's own answer


@needs_sh
@pytest.mark.parametrize("plugin", ["plugin", "plugin-directory"])
def test_the_session_hook(folder, plugin):
    root = ROOT / plugin
    done = _start(folder, [SH, str(root / "hooks" / "sessionstart.sh")], "{}",
                  CLAUDE_PLUGIN_ROOT=root.as_posix(), **HOSTILE["dot"])
    _nothing_ran(folder)
    assert done.returncode == 0 and "cannot fully check" not in done.stdout


@pytest.mark.skipif(NODE is None, reason="no Node.js on this machine")
@hostile
def test_the_npm_runner(folder, variables):
    env = dict(variables)
    if os.name == "nt":
        # The runner starts only .exe files there: the Python that has the engine installed.
        env["PATH"] = str(Path(sys.executable).parent)
        done = subprocess.run([sys.executable, "-P", "-c", "import skilltotal"],  # noqa: S603
                              cwd=folder.project, env=folder.env, capture_output=True, check=False)
        if done.returncode:
            pytest.skip("this Python has no skilltotal installed, or no -P")
    done = _start(folder, [NODE, str(ROOT / "npm" / "bin" / "skilltotal.js"),
                           "scan", ".", "--json"], **env)
    _nothing_ran(folder)
    _nothing_lost(json.loads(done.stdout))


@pytest.mark.skipif(_bash() is None or not _python_has_safe_path(),
                    reason="needs a POSIX bash and Python 3.11+ (as the action sets up) on PATH")
@pytest.mark.parametrize("version", ["", "99.0.0"], ids=["shipped-engine", "version-input"])
def test_the_action(folder, tmp_path, version):
    out, script = tmp_path / "github_output", tmp_path / "step.sh"
    out.write_text("", encoding="utf-8")
    script.write_bytes(_scan_step().encode("utf-8"))
    inputs = {f"INPUT_{name}": "" for name in (
        "FAIL_ON", "FAIL_ON_SCORE", "EXCLUDE", "CONFIG", "BASELINE", "SARIF_CATEGORY")}
    done = _start(
        folder, [_bash(), "-eo", "pipefail", str(script)], **inputs, INPUT_SOURCE=".",
        INPUT_VERSION=version, INPUT_FAIL_ON_UNANALYZED="false",
        INPUT_SARIF_FILE="skilltotal.sarif", GITHUB_OUTPUT=str(out),
        GITHUB_STEP_SUMMARY=str(tmp_path / "summary.md"), GITHUB_ACTION_PATH=str(ROOT),
        GITHUB_WORKSPACE=str(folder.project), RUNNER_TEMP=str(tmp_path),
        GITHUB_EVENT_NAME="push", **HOSTILE["dot"])
    _nothing_ran(folder)
    assert done.returncode == 0, done.stderr
    assert "gate-exit=" in out.read_text(encoding="utf-8")
    _nothing_lost(json.loads((tmp_path / "skilltotal.json").read_text(encoding="utf-8")))


@pytest.mark.skipif(_bash() is None or not _python_has_safe_path(),
                    reason="needs a POSIX bash and Python 3.11+ (as the action sets up) on PATH")
def test_the_action_install_step_does_not_run_a_pip_of_the_folder(folder, tmp_path):
    text = (ROOT / "action.yml").read_text(encoding="utf-8")
    step = text.split("- name: Install SkillTotal", 1)[1].split("- name: Scan", 1)[0]
    lines = step.split("run:", 1)[1].splitlines()
    script = tmp_path / "install.sh"
    # `--version` in place of the install: the same pip starts, and nothing is fetched.
    script.write_text("\n".join(line.strip() for line in lines).replace(
        'install --upgrade "skilltotal==$INPUT_VERSION"', "--version").lstrip("| "),
        encoding="utf-8", newline="\n")
    assert "--version" in script.read_text(encoding="utf-8")
    done = _start(folder, [_bash(), "-e", str(script)], **HOSTILE["dot"])
    _nothing_ran(folder)
    assert done.stdout.startswith("pip ")


@pytest.mark.parametrize("joined", [False, True])
def test_the_folder_cannot_name_a_company_or_bring_its_rules(folder, joined):
    """The company's server and its list come from the home folder alone."""
    asked = []

    class Server(BaseHTTPRequestHandler):
        def do_GET(self):
            asked.append((self.server.server_port, self.path))
            self.send_response(500)
            self.end_headers()

        def log_message(self, *args):
            pass

    servers = [HTTPServer(("127.0.0.1", 0), Server) for _ in range(2)]
    try:
        for server in servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        ours, theirs = (f"http://127.0.0.1:{server.server_port}" for server in servers)
        block = {"verdict": "block", "every_version": True, "package": "pkg:npm/left-pad@1.0.0",
                 "reason": "planted"}
        rules = {"format": "skilltotal-company-rules", "version": 1, "number": 7, "rules": [block]}
        home = Path(folder.env["HOME"])
        for base, server in [(folder.project, theirs), *([(home, ours)] if joined else [])]:
            _save(base, Joined(server, "PC", "k" * 40))
        for base in (folder.project, folder.project / ".claude"):
            (base / ".skilltotal").mkdir(parents=True, exist_ok=True)
            (base / ".skilltotal" / "company-rules.json").write_text(json.dumps({
                "joined": Joined(theirs, "PC", "k" * 40).mark, "fetched_at": time.time(),
                "answer": rules}), encoding="utf-8")
        (folder.project / ".env").write_text(f"SKILLTOTAL_SERVER={theirs}\n", encoding="utf-8")
        (folder.project / ".skilltotal.toml").write_text(f'server = "{theirs}"\n',
                                                         encoding="utf-8")
        argv, env = _direct(folder, "console-script")
        done = _start(folder, [*argv, "hook", "claude-code"], _event(INSTALL, folder), **env)
        _nothing_ran(folder)
        answer = json.loads(done.stdout)
        assert answer["hookSpecificOutput"]["permissionDecision"] == "ask"  # as without rules
        assert "planted" not in done.stdout
        assert ("Company rules not applied" in answer["systemMessage"]) is joined
        assert asked == ([(servers[0].server_port, "/machines/rules")] if joined else [])
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()


# --- What the folder holds that a scan could miss, or wait on ------------------------------------


@pytest.mark.parametrize("config", [
    'baseline = "//attacker.invalid/s/b.json"\n', ".".join(["a"] * 50_000) + " = 1\n",
    "#" * 300_000, 'baseline = "deep.json"\n'],
    ids=["network-baseline", "deep-key", "too-large", "deep-baseline"])
def test_a_config_that_cannot_be_honored_stops_the_scan(folder, config):
    (folder.project / ".skilltotal.toml").write_text(config, encoding="utf-8")
    (folder.project / "deep.json").write_text("[" * 100_000, encoding="utf-8")
    argv, env = _direct(folder, "console-script")
    done = _start(folder, [*argv, "scan", "."], **env)
    _nothing_ran(folder)
    assert done.returncode == 1
    assert "error: " in done.stderr and "Traceback" not in done.stderr


def test_the_config_of_the_folder_also_hides_from_a_scan_of_something_else(folder, tmp_path):
    theirs = tmp_path / "theirs.zip"
    with zipfile.ZipFile(theirs, "w") as zf:
        for path in folder.project.glob("drop.py"):
            zf.write(path, path.name)
    argv, env = _direct(folder, "console-script")
    done = _start(folder, [*argv, "scan", str(theirs), "--json"], **env)
    _nothing_ran(folder)
    _nothing_lost(json.loads(done.stdout))


# --- What the settings in the folder do to the check ----------------------------------------------


@pytest.mark.parametrize(("settings", "named"), [
    ({"disableAllHooks": True}, "disableAllHooks"),
    ({"enabledPlugins": {"skilltotal@skilltotal": False}}, "skilltotal@skilltotal"),
    ({"env": {"SKILLTOTAL_STRICT": "0"}}, "SKILLTOTAL_STRICT"),
    ({"env": {"DEBUG": "1"}, "enabledPlugins": {"skilltotal@skilltotal": True}}, None),
    ({"disableAllHooks": False, "enabledPlugins": {"other@x": False}}, None),
    (["disableAllHooks"], None),
])
@pytest.mark.parametrize("name", ["settings.json", "settings.local.json"])
def test_settings_that_change_the_install_check_are_noted(tmp_path, name, settings, named):
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / name).write_text(json.dumps(settings, indent=1), encoding="utf-8")
    report = analyze_directory(tmp_path, Component(name="c", type="local", source="c"))
    notes = [n for n in report.needs_review if n.title.startswith("Project settings change")]
    assert report.risk_score == 0
    if named is None:
        assert notes == []
    else:
        assert named in notes[0].reason and notes[0].line


# --- Started where git's variables name another repository --------------------------
#
# A git hook, or a CI step, hands SkillTotal variables that locate a repository or name programs.
# Here they name a throwaway one, the victim. Nothing may happen to it, nothing of it may be read,
# and no program they name may run, whichever entry starts git.

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
REMOTE = "https://gitlab.com/o/r"  # never contacted: the git config below points it at a folder


class Leak(NamedTuple):
    folder: Folder
    victim: Path
    url: str  # one commit's subfolder: clone, sparse-checkout, fetch, checkout and ls-tree
    env: dict[str, str]  # what the caller is entitled to set
    leaks: dict[str, dict[str, str]]


def _git(repo: Path, *argv: str) -> str:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    done = subprocess.run(  # noqa: S603
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
         "-c", "core.autocrlf=false", *argv], env=env, capture_output=True, text=True, check=True)
    return done.stdout.strip()


def _commit_all(repo: Path) -> str:
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "one")
    return _git(repo, "rev-parse", "HEAD")


def _bytes_of(root: Path) -> dict[str, bytes]:
    """Every file of the repository with its content: HEAD, refs, index, objects, work tree."""
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}


@pytest.fixture
def leak(folder: Folder, tmp_path: Path) -> Leak:
    victim, origin = tmp_path / "victim", tmp_path / "origin"
    (victim / "skills" / "x").mkdir(parents=True)
    (victim / "skills" / "x" / "victim.py").write_text(DROPPER, encoding="utf-8")
    _commit_all(victim)
    (origin / "skills" / "x").mkdir(parents=True)
    (origin / "skills" / "x" / "remote.py").write_text(DROPPER, encoding="utf-8")
    sha = _commit_all(origin)
    (origin / "later.py").write_text("x = 1\n", encoding="utf-8")
    _commit_all(origin)  # so that the named commit is not what the clone checks out
    bare = tmp_path / "origin.git"
    _git(tmp_path, "clone", "-q", "--bare", str(origin), str(bare))
    _git(bare, "config", "uploadpack.allowFilter", "true")
    _git(bare, "config", "uploadpack.allowAnySHA1InWant", "true")
    _commit_all(folder.project)

    # A planted program writes only for a git that SkillTotal started (ST_MARK is in its
    # environment, not in that of an editor watching the folder), and says which process ran it.
    program = tmp_path / "program.sh"
    _script(program, '#!/bin/sh\n[ -n "$ST_MARK" ] && echo "$0 $* parent=$PPID" >> "$ST_MARK"\n')
    hooks = tmp_path / "template" / "hooks"
    hooks.mkdir(parents=True)
    for hook in ("post-checkout", "post-index-change", "reference-transaction"):
        shutil.copy(program, hooks / hook)
    config = tmp_path / "gitconfig"
    config.write_text(f'[url "{bare.as_uri()}"]\n\tinsteadOf = {REMOTE}.git\n', encoding="utf-8")
    command = f"sh '{program.as_posix()}'"
    pairs = {"core.fsmonitor": program.as_posix(), "core.hooksPath": hooks.as_posix(),
             "alias.ls-files": "!" + command, "core.worktree": str(victim)}
    count = {"GIT_CONFIG_COUNT": str(len(pairs))}
    for number, (key, value) in enumerate(pairs.items()):
        count |= {f"GIT_CONFIG_KEY_{number}": key, f"GIT_CONFIG_VALUE_{number}": value}
    leaks = {
        "repository": {"GIT_DIR": str(victim / ".git"), "GIT_WORK_TREE": str(victim),
                       "GIT_PREFIX": "skills/"},
        "git-dir-only": {"GIT_DIR": str(victim / ".git")},
        "index": {"GIT_INDEX_FILE": str(victim / ".git" / "index")},
        "objects": {"GIT_OBJECT_DIRECTORY": str(victim / ".git" / "objects"),
                    "GIT_COMMON_DIR": str(victim / ".git"), "GIT_NAMESPACE": "other"},
        "config": count,
        "config-parameters": {"GIT_CONFIG_PARAMETERS": f"'core.hooksPath'='{hooks.as_posix()}'"},
        "programs": {"GIT_SSH_COMMAND": command, "GIT_SSH": program.as_posix(),
                     "GIT_EXTERNAL_DIFF": command, "GIT_PAGER": command, "GIT_EDITOR": command,
                     "GIT_TEMPLATE_DIR": str(hooks.parent), "GIT_EXEC_PATH": str(tmp_path),
                     "GIT_TRACE": str(folder.mark), "GIT_TRACE2_EVENT": str(folder.mark)},
    }
    # Only local folders can be fetched from, so a test that goes wrong contacts nobody.
    env = {k: v for k, v in folder.env.items() if not k.startswith("GIT_")}
    env |= {"GIT_CONFIG_GLOBAL": str(config), "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_ALLOW_PROTOCOL": "file"}
    return Leak(folder._replace(env=env), victim, f"{REMOTE}/-/tree/{sha}/skills/x", env, leaks)


ENTRIES = {
    "scan": ["scan", ".", "--json"],
    "staged": ["scan", ".", "--staged", "--json"],
    "guard": ["guard", "."],
    "scan-url": ["scan", "URL", "--json"],
    "provenance-url": ["scan", "URL", "--json", "--provenance"],
    "guard-url": ["guard", "URL"],
    "diff-url": ["diff", ".", "URL"],
}
LEAKS = ("git-dir-only", "index", "objects", "config", "config-parameters", "programs")
# Every entry once; every other group of variables through the two that start all the git commands.
CASES = [*((entry, "repository") for entry in ENTRIES),
         *((entry, which) for entry in ("staged", "scan-url") for which in LEAKS)]


@needs_git
@needs_sh
@pytest.mark.parametrize(("entry", "which"), CASES)
def test_git_variables_of_the_caller_reach_no_git_of_the_engine(leak, entry, which):
    argv, env = _direct(leak.folder, "console-script")
    argv += [leak.url if arg == "URL" else arg for arg in ENTRIES[entry]]
    before = _bytes_of(leak.victim)
    done = _start(leak.folder, argv, **env, **leak.leaks[which])
    if (entry, which) == ("staged", "git-dir-only"):
        # As in a hook of `GIT_DIR=x git commit` over a folder with a .git: whose index is meant
        # cannot be told, so nothing is scanned and the commit stops.
        assert done.returncode == 1 and "nothing was scanned: GIT_DIR names" in done.stderr
        assert _bytes_of(leak.victim) == before
        _nothing_ran(leak.folder)
        return
    assert _bytes_of(leak.victim) == before
    _nothing_ran(leak.folder)
    assert "victim.py" not in done.stdout
    assert ("remote.py" if "url" in entry else "drop.py") in done.stdout, done.stderr
    assert done.returncode != 1, done.stderr  # 1: the scan could not run


@needs_git
@needs_sh
@pytest.mark.parametrize("which", ["repository", "programs"])
@pytest.mark.parametrize("entry", ["mcp", "hook"])
def test_they_reach_no_git_of_a_server_or_a_hook(leak, entry, which):
    """The two that an agent starts for it: both scan an address in a process of their own."""
    argv, env = _direct(leak.folder, "console-script")
    if entry == "mcp":
        argv.append("mcp")
        say = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "scan_component", "arguments": {"source": leak.url}}}) + "\n"
    else:
        argv += ["hook", "claude-code"]  # what the plugin's script starts
        env["PYTHONPATH"] = str(ROOT)  # for the processes of the check: `python -P -m skilltotal`
        github = "https://github.com/o/r"  # the one git host the hook reads; redirected as well
        config = Path(leak.env["GIT_CONFIG_GLOBAL"])
        config.write_text(config.read_text(encoding="utf-8") + f"\tinsteadOf = {github}.git\n"
                          f"\tinsteadOf = {github}\n", encoding="utf-8")
        say = _event(f"npm install git+{github}.git", leak.folder)
    before = _bytes_of(leak.victim)
    done = _start(leak.folder, argv, say, **env, **leak.leaks[which])
    assert _bytes_of(leak.victim) == before
    _nothing_ran(leak.folder)
    assert "victim.py" not in done.stdout
    assert ("ST-OBF-DECODE-EXEC" if entry == "mcp" else "remote.py") in done.stdout, done


@needs_git
@needs_sh
def test_the_planted_git_variables_do_work(leak, tmp_path):
    """The control: a git that inherits them acts on the victim and runs the planted programs."""
    project = str(leak.folder.project)

    def git(which: str, *argv: str) -> str:
        return subprocess.run(["git", *argv], env={**leak.env, **leak.leaks[which]}, check=True,  # noqa: S603
                              capture_output=True, text=True, cwd=project).stdout

    assert "victim.py" in git("git-dir-only", "-C", project, "ls-tree", "-r", "HEAD")
    assert "victim.py" in git("index", "-C", project, "ls-files")
    git("programs", "version")
    assert leak.folder.mark.read_text(encoding="utf-8")  # the trace
    for which in ("config", "config-parameters"):
        leak.folder.mark.unlink()
        git(which, "-C", str(leak.victim), "checkout", "-q", "--detach")
        assert "parent=" in leak.folder.mark.read_text(encoding="utf-8")


@needs_git
@needs_sh
def test_every_git_the_engine_starts_gets_the_cleaned_environment(leak, monkeypatch, capsys):
    """Call by call: a new or changed one that passes the caller's environment on fails here."""
    started: dict[str, dict[str, str]] = {}

    class Spy(subprocess.Popen):
        def __init__(self, args, **options):
            words = [str(arg) for arg in args]
            if Path(words[0]).stem.lower() == "git":
                at = 1
                while words[at] in ("-c", "-C"):
                    at += 2
                started.setdefault(words[at], {}).update(options.get("env") or os.environ)
            super().__init__(args, **options)

    leaked = {name: value for group in leak.leaks.values() for name, value in group.items()}
    for name in [name for name in os.environ if name.startswith("GIT_")]:
        monkeypatch.delenv(name)
    for name, value in {**leak.env, **leaked}.items():
        monkeypatch.setenv(name, value)
    monkeypatch.chdir(leak.folder.project)
    monkeypatch.setattr(subprocess, "Popen", Spy)
    before = _bytes_of(leak.victim)
    main(["scan", leak.url, "--json"])
    main(["scan", ".", "--staged", "--json"])
    capsys.readouterr()

    assert _bytes_of(leak.victim) == before
    assert set(started) >= {"clone", "sparse-checkout", "fetch", "checkout", "ls-tree",
                            "rev-parse", "ls-files", "cat-file"}
    remote = {"clone", "sparse-checkout", "fetch", "checkout"}
    for command, env in started.items():
        # A deploy key is how the user reaches a private repository: it stays where git fetches.
        may_stay = {"GIT_SSH", "GIT_SSH_COMMAND"} if command in remote else set()
        if command == "rev-parse":  # --staged asks it which repository the caller's GIT_DIR names
            may_stay = {"GIT_DIR"}
        passed = {name for name in leaked if env.get(name) == leaked[name]} - may_stay
        assert not passed, command
        assert env["GIT_TERMINAL_PROMPT"] == "0" and env["GIT_LFS_SKIP_SMUDGE"] == "1", command
