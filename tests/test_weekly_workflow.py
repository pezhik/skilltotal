"""The weekly upload check and its cleanup, run as the runner runs them, on a made-up `gh`.

The two steps read and delete Code Scanning analyses of the repository, so a mistake in them leaves
a fixture's alerts on the main branch or deletes another tool's. Needs bash and jq (GitHub's Linux
and macOS runners have both); on Windows SKILLTOTAL_TEST_BASH names the bash, as in
test_action_run.py.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess  # nosec B404 - runs the workflow's own steps with bash
import sys
from pathlib import Path

import pytest

from skilltotal.scanners.shell_script import _RUN_KEY, _indent, _yaml_value

WORKFLOW = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "weekly.yml"
CHECK, DELETE = "Assert Code Scanning has the findings", "Delete the uploaded analyses"
OURS, OLD = "weekly-upload-check/77-2", "weekly-upload-check/77-1"  # a re-run, and the run before


def _bash() -> str | None:
    if os.name == "nt":
        return os.environ.get("SKILLTOTAL_TEST_BASH") or None
    return shutil.which("bash")


needs_tools = pytest.mark.skipif(_bash() is None or shutil.which("jq") is None,
                                 reason="needs a POSIX bash and jq")

FAKES = 'gh() { "$FAKE_PYTHON" "$FAKE_GH" "$@"; }\nsleep() { :; }\n'
# What GitHub does: 404 with the JSON on stdout while there is nothing to list, newest first, and
# only the newest analysis of a tool, category and branch can be deleted.
FAKE_GH = r"""
import json, os, subprocess, sys
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

path = Path(os.environ["FAKE_STATE"])
state = json.loads(path.read_text(encoding="utf-8"))
args = sys.argv[1:]
sys.stdout.reconfigure(newline="\n")
url = urlsplit(next(a for a in args if a.startswith("repos/")))

def leave(code, said):
    path.write_text(json.dumps(state), encoding="utf-8")
    print(json.dumps(said) if isinstance(said, dict) else said, end="")
    sys.exit(code)

if "DELETE" in args:
    wanted = url.path.rsplit("/", 1)[1]
    state["deletes"].append(wanted)
    if state["refuse"].get(wanted):
        state["refuse"][wanted] -= 1
        leave(1, {"message": "Server Error", "status": "500"})
    found = [a for a in state["analyses"] if str(a["id"]) == wanted]
    same = lambda a: (a["tool"], a["category"], a["ref"])
    newest = [a for a in state["analyses"] if found and same(a) == same(found[0])][:1]
    if not found or found != newest:
        leave(1, {"message": "Analysis specified is not deletable.", "status": "400"})
    state["analyses"].remove(found[0])
    leave(0, {"next_analysis_url": None})

state["lists"] += 1
if state["broken_from"] and state["lists"] >= state["broken_from"]:
    leave(1, state["error"])
asked = parse_qs(url.query)
listed = [a for a in state["analyses"] if a["after"] < state["lists"]
          and asked["tool_name"] == [a["tool"]] and asked.get("ref", [a["ref"]]) == [a["ref"]]]
if not listed:
    leave(1, {"message": "no analysis found", "status": "404"})
done = subprocess.run(["jq", "-r", args[args.index("--jq") + 1]], input=json.dumps(listed),
                      capture_output=True, text=True, check=True)
leave(0, done.stdout)
"""


def _step(name: str) -> tuple[str, str]:
    """A step's keys and its `run:` text, as the runner gets it."""
    text = WORKFLOW.read_text(encoding="utf-8")
    start = text.index(f"      - name: {name}\n")
    match = _RUN_KEY.search(text, start)
    key_line = text.rfind("\n", 0, match.start()) + 1
    return text[start:key_line], "".join(_yaml_value(text, match.end(), _indent(text, key_line))[0])


def _analysis(number: int, category: str = OURS, after: int = 0, count: int = 5,
              tool: str = "SkillTotal", ref: str = "refs/heads/main") -> dict:
    return {"id": number, "category": category, "after": after, "results_count": count,
            "tool": tool, "ref": ref}


OTHERS = [_analysis(90, "skilltotal/examples"), _analysis(91, "weekly-upload-check-2"),
          _analysis(92, tool="CodeQL")]
SERVER_ERROR = {"message": "Server Error", "status": "500"}


class GitHub:
    def __init__(self, folder: Path, analyses: list[dict], refuse: dict | None = None,
                 broken_from: int = 0, error: dict | str = "") -> None:
        self._folder, self._state = folder, folder / "state.json"
        self._state.write_text(json.dumps({"analyses": analyses, "lists": 0, "deletes": [],
                                           "refuse": refuse or {}, "error": error,
                                           "broken_from": broken_from}), encoding="utf-8")
        (folder / "fake_gh.py").write_text(FAKE_GH, encoding="utf-8")

    def run(self, step: str) -> int:
        script = self._folder / "step.sh"
        script.write_bytes((FAKES + _step(step)[1]).encode("utf-8"))
        env = {**os.environ, "FAKE_PYTHON": sys.executable,
               "FAKE_GH": str(self._folder / "fake_gh.py"), "FAKE_STATE": str(self._state),
               "GITHUB_REPOSITORY": "o/r", "UPLOAD_CATEGORY": OURS, "GITHUB_REF": "refs/heads/main"}
        done = subprocess.run([_bash(), "-e", str(script)], env=env,  # nosec B603
                              capture_output=True, text=True, timeout=120, check=False)
        self.log = done.stdout + done.stderr
        return done.returncode

    @property
    def state(self) -> dict:
        return json.loads(self._state.read_text(encoding="utf-8"))


@needs_tools
def test_the_upload_is_found_and_only_its_category_is_deleted(tmp_path):
    """It is there on the third look; an earlier run left one behind, on another branch too."""
    github = GitHub(tmp_path, [_analysis(12, after=2), *OTHERS, _analysis(11, OLD),
                               _analysis(10, "weekly-upload-check", ref="refs/heads/try")])
    assert github.run(CHECK) == 0, github.log
    assert github.run(DELETE) == 0, github.log
    assert github.state["analyses"] == OTHERS
    assert github.state["deletes"] == ["12", "11", "10"]


@needs_tools
@pytest.mark.parametrize("others", [[], OTHERS], ids=["nothing at all", "others"])
def test_no_upload_fails_after_every_try_and_deletes_nothing(tmp_path, others):
    github = GitHub(tmp_path, others)
    assert github.run(CHECK) == 1 and "::error::Code Scanning has no" in github.log
    assert github.state["lists"] == 12  # the 404 on stdout did not pass for an answer
    assert github.run(DELETE) == 1 and "::error::" in github.log
    assert github.state["deletes"] == [] and github.state["analyses"] == others


@needs_tools
def test_an_upload_later_than_the_check_is_still_deleted(tmp_path):
    github = GitHub(tmp_path, [_analysis(12, after=15)])
    assert github.run(CHECK) == 1
    assert github.run(DELETE) == 0, github.log
    assert github.state["analyses"] == []


@needs_tools
def test_an_empty_analysis_fails_the_check_and_is_deleted(tmp_path):
    github = GitHub(tmp_path, [_analysis(12, count=0)])
    assert github.run(CHECK) == 1 and "holds no finding" in github.log
    assert github.run(DELETE) == 0 and github.state["analyses"] == []


@needs_tools
def test_a_refused_delete_is_tried_again(tmp_path):
    github = GitHub(tmp_path, [_analysis(12), _analysis(11, OLD)], refuse={"12": 1})
    assert github.run(DELETE) == 0, github.log
    assert github.state["deletes"] == ["12", "11", "12"] and github.state["analyses"] == []


@needs_tools
def test_a_delete_that_keeps_failing_ends_red(tmp_path):
    github = GitHub(tmp_path, [_analysis(12), _analysis(11, OLD)], refuse={"11": 99})
    assert github.run(DELETE) == 1 and "::error::" in github.log
    assert [a["id"] for a in github.state["analyses"]] == [11]


@needs_tools
@pytest.mark.parametrize("error", [SERVER_ERROR, {"message": "Not Found", "status": "404"}, ""],
                         ids=["500", "another 404", "no answer"])
@pytest.mark.parametrize("refuse", [{}, {"11": 1}], ids=["deleted", "one left"])
def test_a_failed_list_call_does_not_say_that_nothing_is_left(tmp_path, error, refuse):
    """The first list is answered, no later one is."""
    github = GitHub(tmp_path, [_analysis(12), _analysis(11, OLD)], refuse, 2, error)
    assert github.run(DELETE) == 1 and "::error::" in github.log
    assert github.state["lists"] == 12


@needs_tools
def test_what_an_earlier_attempt_left_is_not_this_upload(tmp_path):
    """The new upload failed: the check says so, and the cleanup still removes the old one."""
    github = GitHub(tmp_path, [_analysis(11, OLD)])
    assert github.run(CHECK) == 1 and "::error::Code Scanning has no" in github.log
    assert github.run(DELETE) == 1 and github.state["analyses"] == []


@needs_tools
def test_the_cleanup_waits_for_this_upload_after_an_old_one(tmp_path):
    github = GitHub(tmp_path, [_analysis(12, after=3), _analysis(11, OLD)])
    assert github.run(DELETE) == 0, github.log
    assert github.state["deletes"] == ["11", "12"] and github.state["analyses"] == []


def test_the_upload_has_a_category_of_its_own_run():
    text = WORKFLOW.read_text(encoding="utf-8")
    run = "${{ github.run_id }}-${{ github.run_attempt }}"
    assert f"      UPLOAD_CATEGORY: weekly-upload-check/{run}" in text.splitlines()
    assert "          sarif-category: ${{ env.UPLOAD_CATEGORY }}\n" in text


def test_the_cleanup_runs_after_a_failure_and_only_its_job_may_write():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "        if: always()\n" in _step(DELETE)[0]
    assert text.index(CHECK) < text.index(DELETE)
    assert text.count("security-events: write") == 1
    assert "\npermissions:\n  contents: read\n" in text
