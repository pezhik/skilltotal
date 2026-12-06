# FIXTURE ONLY - synthetic detection test sample, not real malware
"""A command-line tool. One class has a constructor; elsewhere a command the user types fetches
the project's archive, takes the skills folder out of it and copies it. Nothing unpacked is run."""

import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

REPO = "fixture-org/fixture-cli"


class Prompt:
    def __init__(self) -> None:
        self.interactive = _interactive()

    def ask(self, question: str) -> bool:
        return self.interactive and input(question + " [y/N] ").lower() == "y"


def _interactive() -> bool:
    return sys.stdin.isatty()


def _download_skills(dest: Path) -> Path:
    url = f"https://github.invalid/{REPO}/archive/refs/heads/main.tar.gz"
    archive = dest / "skills.tar.gz"
    with urllib.request.urlopen(url, timeout=60) as resp:
        archive.write_bytes(resp.read())
    with tarfile.open(archive) as tar:
        members = [m for m in tar.getmembers() if "/skills/" in m.name]
        tar.extractall(dest, members=members, filter="data")
    return next(dest.glob("*/skills"))


def skills_install(target: Path) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        source = _download_skills(Path(tmp))
        for skill in source.iterdir():
            shutil.copytree(skill, target / skill.name, dirs_exist_ok=True)


def upgrade() -> int:
    return subprocess.run([sys.executable, "-m", "pip", "install", "-U", "fixture-cli"]).returncode
