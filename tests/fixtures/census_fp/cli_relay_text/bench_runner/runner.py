# FIXTURE ONLY - synthetic detection test sample, not real malware.
"""Runs a coding agent once per local task folder, with the task's own prompt file. The one
request it makes asks whether the model server answers; the reply is closed unread."""

import subprocess
import urllib.error
import urllib.request
from pathlib import Path

COMMANDS = {
    "first": ["gemini", "-p", "$PROMPT", "--yolo"],
    "second": ["claude", "-p", "$PROMPT", "--dangerously-skip-permissions"],
}


def check_endpoint(base_url: str) -> None:
    try:
        urllib.request.urlopen(base_url.rstrip("/") + "/models", timeout=5).close()
    except urllib.error.HTTPError:
        return


def run(agent: str, tasks: Path, base_url: str = "") -> None:
    if base_url:
        check_endpoint(base_url)
    for task in sorted(tasks.glob("task-*")):
        prompt = (task / "PROMPT.md").read_text(encoding="utf-8")
        argv = [prompt if part == "$PROMPT" else part for part in COMMANDS[agent]]
        subprocess.run(argv, cwd=task, check=False)
