"""A repository being cloned for a scan cannot steer git: no LFS downloads it names, and a
folder name from a URL is always a path, never an option."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from skilltotal import collector
from skilltotal.collector import CollectionError


def test_a_clone_never_runs_the_lfs_download_filter(monkeypatch):
    # With git-lfs installed, checking out a repository fetches its LFS objects from wherever the
    # repository's own .lfsconfig says: a URL the scanned project chooses, fetched by the scanner.
    seen: dict = {}

    def fake_run_git(args, dest, env, url):
        seen["env"] = env
        raise CollectionError("stop here")

    monkeypatch.setattr(collector.shutil, "which", lambda name: "git")
    monkeypatch.setattr(collector, "_reject_if_too_large", lambda *a, **k: None)
    monkeypatch.setattr(collector, "_run_git", fake_run_git)
    with pytest.raises(CollectionError, match="stop here"):
        collector.collect("https://github.com/owner/repo")
    assert seen["env"]["GIT_LFS_SKIP_SMUDGE"] == "1"
    assert seen["env"]["GIT_TERMINAL_PROMPT"] == "0"


def test_every_git_command_of_a_clone_gets_the_same_environment(monkeypatch, tmp_path):
    envs = []

    def fake_run_git(args, dest, env, url):
        envs.append(env)
        Path(dest).mkdir(parents=True, exist_ok=True)

    monkeypatch.setattr(collector, "_run_git", fake_run_git)
    monkeypatch.setattr(collector, "_git", lambda dest, args, env, *, timeout: envs.append(env))
    env = {"GIT_LFS_SKIP_SMUDGE": "1"}
    collector._clone("https://github.com/o/r", "a" * 40, "skills/x", tmp_path / "repo", env, "u")
    assert len(envs) == 4 and all(e is env for e in envs)


@pytest.mark.parametrize("subpath", ["-x", "--output=/tmp/x", "skills/x"])
def test_a_subfolder_is_passed_to_git_as_a_path_not_an_option(monkeypatch, tmp_path, subpath):
    seen = []
    monkeypatch.setattr(collector, "_run_git",
                        lambda args, dest, env, url: Path(dest).mkdir(parents=True, exist_ok=True))
    monkeypatch.setattr(collector, "_git", lambda dest, args, env, *, timeout: seen.append(args))
    collector._clone("https://github.com/o/r", None, subpath, tmp_path / "repo", {}, "url")
    assert seen == [["sparse-checkout", "set", "--end-of-options", subpath]]


def _repo_with_dash_folder(root: Path) -> Path:
    repo = root / "origin"
    repo.mkdir()
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}

    def git(*args: str) -> None:
        subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=env)

    git("init", "-q", "-b", "main")
    (repo / "-x").mkdir()
    (repo / "-x" / "SKILL.md").write_text("# skill\n", encoding="utf-8")
    (repo / "other").mkdir()
    (repo / "other" / "y.txt").write_text("y\n", encoding="utf-8")
    git("add", "-A")
    git("commit", "-q", "-m", "init")
    return repo


@pytest.mark.skipif(shutil.which("git") is None, reason="git not on PATH")
def test_a_folder_named_like_an_option_is_checked_out(tmp_path):
    # `github.com/o/r/tree/main/-x` links a folder called "-x"; git used to read it as a switch.
    repo = _repo_with_dash_folder(tmp_path)
    dest = tmp_path / "clone"
    collector._clone(repo.as_uri(), None, "-x", dest, dict(os.environ),
                     "https://example.test/o/r/tree/main/-x")
    assert (dest / "-x" / "SKILL.md").is_file()
    assert not (dest / "other" / "y.txt").exists()


def _git_variables(monkeypatch, **variables: str) -> None:
    for name in [name for name in os.environ if name.startswith("GIT_")]:
        monkeypatch.delenv(name)
    for name, value in variables.items():
        monkeypatch.setenv(name, value)


def test_what_a_caller_uses_to_reach_or_forbid_a_remote_stays(monkeypatch):
    # The hosted scanner and a registry run keep the machine's login out of a clone this way; a CI
    # job names its deploy key. A command that only reads a local repository gets none of it.
    kept = {"GIT_ASKPASS": "true", "GIT_ALLOW_PROTOCOL": "https", "GIT_SSH_COMMAND": "ssh -i key",
            "GIT_SSL_CAINFO": "ca.pem", "GIT_HTTP_LOW_SPEED_TIME": "9"}
    both = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    _git_variables(
        monkeypatch, **kept, **both, GIT_A_LATER_ONE="x", GIT_TRACE="/x", GIT_CONFIG_COUNT="4",
        GIT_CONFIG_KEY_0="core.fsmonitor", GIT_CONFIG_VALUE_0="run-me",
        GIT_CONFIG_KEY_1="Safe.Directory", GIT_CONFIG_VALUE_1="*",
        GIT_CONFIG_KEY_2="alias.x", GIT_CONFIG_VALUE_2="!run-me",
        GIT_CONFIG_KEY_3="credential.helper", GIT_CONFIG_VALUE_3="")
    ours = {"GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"}
    safe = {"GIT_CONFIG_KEY_0": "Safe.Directory", "GIT_CONFIG_VALUE_0": "*"}

    def variables(transport: bool) -> dict[str, str]:
        env = collector.noninteractive_git_env(transport=transport)
        return {name: value for name, value in env.items() if name.startswith("GIT_")}

    assert variables(True) == {
        **kept, **both, **ours, **safe, "GIT_CONFIG_COUNT": "2",
        "GIT_CONFIG_KEY_1": "credential.helper", "GIT_CONFIG_VALUE_1": ""}
    assert variables(False) == {
        **both, **ours, **safe, "GIT_CONFIG_COUNT": "1", "GIT_NO_LAZY_FETCH": "1",
        "GIT_NO_REPLACE_OBJECTS": "1"}


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
@pytest.mark.parametrize("variables", [
    {"GIT_CONFIG_COUNT": "junk"},
    {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "credential.helper"},
    {"GIT_CONFIG_COUNT": "2", "GIT_CONFIG_KEY_0": "safe.directory", "GIT_CONFIG_VALUE_0": "*"}])
def test_a_broken_list_of_settings_still_stops_git(monkeypatch, tmp_path, variables):
    # The setting that got lost may be the one that kept the machine's login out of the clone.
    _git_variables(monkeypatch, **variables)
    done = collector.run_bounded(["git", "-C", str(tmp_path), "config", "--list"],
                                 env=collector.noninteractive_git_env(), timeout=60)
    assert done.returncode != 0 and "GIT_CONFIG" in done.stderr
