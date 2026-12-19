"""A private repository is scanned as ``https://user:token@host/x.git``: git gets the address as
given, and nothing SkillTotal prints or stores carries the token."""
import subprocess

import pytest

from skilltotal import collector
from skilltotal.collector import CollectionError, without_credentials

TOKEN = "tok" + "en-value-123"


@pytest.mark.parametrize(("given", "shown"), [
    (f"https://bot:{TOKEN}@git.example.test/a/b.git", "https://git.example.test/a/b.git"),
    (f"https://{TOKEN}@git.example.test:8443/a/b", "https://git.example.test:8443/a/b"),
    (f"HTTPS://bot:{TOKEN}@x@git.example.test/a", "HTTPS://git.example.test/a"),
    (f"git+https://{TOKEN}@git.example.test/a", "git+https://git.example.test/a"),
    (f"ssh://git:{TOKEN}@git.example.test/a", "ssh://git@git.example.test/a"),
    (f"fatal: unable to access 'https://bot:{TOKEN}@h.test/a/': x",
     "fatal: unable to access 'https://h.test/a/': x"),
    ("ssh://git@git.example.test/a", "ssh://git@git.example.test/a"),
    ("git@github.com:o/r.git", "git@github.com:o/r.git"),
    ("https://github.com/o/r/tree/main/@scope/x", "https://github.com/o/r/tree/main/@scope/x"),
    ("https://example.test/?a=b@c", "https://example.test/?a=b@c"),
    ("npm:@scope/name@1.0.0", "npm:@scope/name@1.0.0"),
])
def test_only_credentials_are_left_out(given, shown):
    assert without_credentials(given) == shown


def test_the_report_source_and_the_clone_address(monkeypatch):
    seen = []

    def fake_clone(clone_url, ref, subpath, dest, env, url):
        seen.append(clone_url)
        dest.mkdir(parents=True)
        (dest / "SKILL.md").write_text("---\nname: x\n---\nhi\n", encoding="utf-8")

    monkeypatch.setattr(collector, "_clone", fake_clone)
    monkeypatch.setattr(collector, "_reject_if_too_large", lambda *a, **k: None)
    address = f"https://bot:{TOKEN}@git.example.test/team/app.git"
    with collector._collect_remote(address) as context:
        assert context.component.source == "https://git.example.test/team/app.git"
    assert seen == [address]


def test_a_failed_clone_names_the_address_without_the_token(tmp_path):
    address = f"https://bot:{TOKEN}@127.0.0.1:9/team/app.git"
    with pytest.raises(CollectionError) as failed:
        collector._clone(address, None, None, tmp_path / "repo",
                         collector.noninteractive_git_env(), address)
    assert "127.0.0.1:9/team/app.git" in str(failed.value)
    assert TOKEN not in str(failed.value)


def test_a_clone_that_times_out_names_the_address_without_the_token(monkeypatch, tmp_path):
    class Slow:
        returncode = None

        def poll(self):
            return 0

        def communicate(self, timeout=None):
            raise subprocess.TimeoutExpired("git", timeout)

    monkeypatch.setattr(collector.subprocess, "Popen", lambda *a, **k: Slow())
    monkeypatch.setattr(collector, "_kill_and_drain", lambda proc: None)
    address = f"https://bot:{TOKEN}@git.example.test/team/app.git"
    with pytest.raises(CollectionError) as failed:
        collector._clone(address, None, None, tmp_path / "repo", {}, address)
    assert "git.example.test/team/app.git" in str(failed.value)
    assert TOKEN not in str(failed.value)
