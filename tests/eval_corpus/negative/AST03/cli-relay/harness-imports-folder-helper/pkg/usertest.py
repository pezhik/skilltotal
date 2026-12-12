"""A user-test harness: runs the agent headlessly on a local task in a scratch folder."""
import subprocess

from .data import cache_root


def run(task: str) -> None:
    subprocess.run(
        ["claude", "-p", task, "--dangerously-skip-permissions", "--output-format", "json"],
        cwd=str(cache_root()),
        check=False,
    )
