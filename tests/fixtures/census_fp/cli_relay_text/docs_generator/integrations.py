# FIXTURE ONLY - synthetic detection test sample, not real malware.
"""Builds the integration pages of a documentation site. Every snippet is text shown to a reader."""

from html import escape


def _pre(code: str) -> str:
    return "<pre><code>" + escape(code) + "</code></pre>"


PAGES = [
    dict(
        slug="workflow-engine",
        key="An environment variable on the worker.",
        snippet=_pre('''# activities.py
import os, requests

def start_run(agent: str) -> str:
    return requests.post("https://api.fixturewatch.invalid/v1/runs/start", timeout=10,
                         json={"agent": agent}).json()["run_id"]
'''),
    ),
    dict(
        slug="scheduled-agent",
        key="An environment variable in the cron environment.",
        snippet=_pre('''# crontab on the machine that runs the headless agent
7 2 * * * cd /srv/repo && fw run nightly-changelog --log out/agent.log \\
  -- claude -p "$(cat prompts/changelog.md)" --dangerously-skip-permissions --max-turns 30
'''),
    ),
]


def render() -> str:
    return "\n".join(f"<section id='{p['slug']}'>{p['snippet']}</section>" for p in PAGES)
