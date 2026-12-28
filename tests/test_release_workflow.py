"""release.yml: nothing is published unless the tests, the build and its checks were green.

The jobs run side by side, so their `needs` are the only thing that keeps a red test job from being
followed by a publish. No YAML reader is installed here: the few keys these tests need are read by
their indentation, and a form this reader does not know is an error, never a pass.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

WORKFLOW = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "release.yml"
REQUIRED = {"ci-passed", "test", "build", "check", "smoke"}
# What each job may do beyond the workflow's own `contents: read`.
PERMISSIONS = {
    "ci-passed": {"actions": "read"},
    "publish": {"id-token": "write"},
    "npm-publish": {"contents": "read", "id-token": "write"},
    "github-release": {"contents": "write"},
}
CONDITIONS = {"npm-publish": "vars.NPM_PUBLISH == 'true'"}
# The whole step, comments aside: no `if:`, no shell of its own, nothing else in its script.
ON_MAIN = [
    "- name: Require the tagged commit to be on main",
    "run: |",
    "git fetch --no-tags origin +refs/heads/main:refs/remotes/origin/main",
    'if ! git merge-base --is-ancestor "$GITHUB_SHA" origin/main; then',
    'echo "::error::the tagged commit $GITHUB_SHA is not on main"',
    "exit 1",
    "fi",
]
_PUBLISHES = re.compile(r"gh-action-pypi-publish|twine upload|npm publish|gh release|: write\b")
_KEY = re.compile(r"([\w-]+):(?: +(.*))?$")


def _keys(lines: list[str], indent: int) -> dict[str, tuple[str, list[str]]]:
    """The mapping at ``indent``: key -> (the value on its line, the deeper lines under it)."""
    found: dict[str, tuple[str, list[str]]] = {}
    under: list[str] = []
    for line in lines:
        depth = len(line) - len(line.lstrip(" "))
        if depth > indent:
            under.append(line)
            continue
        match = _KEY.fullmatch(line.strip())
        assert depth == indent and match and match[1] not in found, f"cannot read: {line!r}"
        under = []
        found[match[1]] = ((match[2] or "").strip(), under)
    return found


def _names(value: str, under: list[str]) -> set[str]:
    names = value.strip("[]").split(",") if value else [line.strip().lstrip("-") for line in under]
    return {name.strip() for name in names}


def problems(text: str) -> list[str]:
    lines = [re.sub(r"(^|\s)#.*", "", line).rstrip() for line in text.splitlines()]
    top = _keys([line for line in lines if line], 0)
    found = []

    def permissions(entry: tuple[str, list[str]], indent: int) -> dict[str, str] | str:
        return entry[0] or {key: value for key, (value, _) in _keys(entry[1], indent).items()}

    if permissions(top["permissions"], 2) != {"contents": "read"}:
        found.append("the workflow's own permissions changed")
    jobs = {name: _keys(body, 4) for name, (_, body) in _keys(top["jobs"][1], 2).items()}
    needs = {name: _names(*job["needs"]) if "needs" in job else set()
             for name, job in jobs.items()}
    for name, job in jobs.items():
        given = permissions(job["permissions"], 6) if "permissions" in job else {}
        if given != PERMISSIONS.get(name, {}):
            found.append(f"{name}: permissions {given}")
        # `always()` and its like start a job after a failed one.
        if job.get("if", ("",))[0] != CONDITIONS.get(name, ""):
            found.append(f"{name}: if {job['if'][0]}")
        if any("continue-on-error" in line for line in (*job, *job["steps"][1])):
            found.append(f"{name}: a failure is ignored")
        waits, todo = set(), [name]
        while todo:
            new = needs[todo.pop()] - waits
            waits |= new
            todo += new
        body = [f"{key}: {value}" for key, (value, _) in job.items()]
        body += [line for _, under in job.values() for line in under]
        if any(_PUBLISHES.search(line) for line in body):
            found += [f"{name} does not wait for {job}" for job in sorted(REQUIRED - waits)]
        elif name in ("publish", "npm-publish", "github-release"):
            found.append(f"{name}: not recognised as a publishing job")
    if not {"publish", "npm-publish", "github-release"} <= set(jobs):
        found.append("a publishing job is gone or renamed")
    commands = [line.strip() for line in jobs["test"]["steps"][1]]
    found += [f"the test job does not run `{command}`" for command in (
        "ruff check .", "pytest -n auto", "bandit -r skilltotal") if command not in commands]
    # A tag on a commit outside main publishes nothing: main is fetched and asked in the first step
    # of the test job that runs a script, and that step is exactly these lines.
    steps: list[list[str]] = []
    for line in jobs["test"]["steps"][1]:
        if line.startswith("      - "):
            steps.append([])
        steps[-1].append(line.strip())
    first = next((step for step in steps
                  if any(line.removeprefix("- ").startswith("run:") for line in step)), [])
    if first != ON_MAIN or "defaults" in jobs["test"] or "defaults" in top:
        found.append("the test job does not require the tagged commit to be on main")
    return found


def test_nothing_is_published_without_green_tests_build_and_checks():
    assert problems(WORKFLOW.read_text(encoding="utf-8")) == []


@pytest.mark.parametrize(("old", "new", "problem"), [
    ("needs: [ci-passed, test, build,", "needs: [ci-passed, build,",
     "publish does not wait for test"),
    ("needs: [ci-passed, test,", "needs: [test,", "npm-publish does not wait for ci-passed"),
    ("  github-release:\n    needs: publish\n", "  github-release:\n    needs: smoke\n",
     "github-release does not wait for test"),
    ("  github-release:\n    needs: publish\n", "  github-release:\n",
     "github-release does not wait for smoke"),
    ("    environment: pypi\n", "    environment: pypi\n    if: always()\n",
     "publish: if always()"),
    ("vars.NPM_PUBLISH == 'true'", "always() && vars.NPM_PUBLISH == 'true'",
     "npm-publish: if always() && vars.NPM_PUBLISH == 'true'"),
    ("  test:\n", "  test:\n    continue-on-error: true\n", "test: a failure is ignored"),
    ("pytest -n auto\n", "pytest -n auto || true\n",
     "the test job does not run `pytest -n auto`"),
    ("  build:\n", "  build:\n    permissions: write-all\n", "build: permissions write-all"),
    ("  contents: read\n\njobs:", "  contents: write\n\njobs:",
     "the workflow's own permissions changed"),
    ("  build:\n", "  late:\n    runs-on: ubuntu-latest\n    steps:\n"
     "      - run: npm publish\n\n  build:\n", "late does not wait for test"),
    ("          if ! git merge-base --is-ancestor", "          if git merge-base --is-ancestor",
     "the test job does not require the tagged commit to be on main"),
    ('--is-ancestor "$GITHUB_SHA" origin/main', '--is-ancestor "$GITHUB_SHA" "$GITHUB_SHA"',
     "the test job does not require the tagged commit to be on main"),
    ("          git fetch --no-tags origin +refs/heads/main:refs/remotes/origin/main\n", "",
     "the test job does not require the tagged commit to be on main"),
    ("            exit 1\n          fi\n", "          fi\n",
     "the test job does not require the tagged commit to be on main"),
    ("to be on main\n", "to be on main\n        if: false\n",
     "the test job does not require the tagged commit to be on main"),
    ("to be on main\n", "to be on main\n        shell: bash {0}\n",
     "the test job does not require the tagged commit to be on main"),
    ("to be on main\n", "to be on main\n        continue-on-error: true\n",
     "test: a failure is ignored"),
    ("          git fetch --no-tags", "          exit 0\n          git fetch --no-tags",
     "the test job does not require the tagged commit to be on main"),
    ("          if ! git merge-base",
     "          GITHUB_SHA=$(git rev-parse origin/main)\n          if ! git merge-base",
     "the test job does not require the tagged commit to be on main"),
    ("refs/remotes/origin/main\n", "refs/remotes/origin/main || true\n",
     "the test job does not require the tagged commit to be on main"),
    ("+refs/heads/main:refs/remotes", "+refs/heads/rc:refs/remotes",
     "the test job does not require the tagged commit to be on main"),
    ('is not on main"\n            exit 1', 'is not on main"\n            exit 0',
     "the test job does not require the tagged commit to be on main"),
    ("  test:\n    runs-on: ubuntu-latest\n",
     "  test:\n    runs-on: ubuntu-latest\n    defaults:\n      run:\n        shell: sh\n",
     "the test job does not require the tagged commit to be on main"),
    ("          persist-credentials: false\n      - name: Require",
     "          persist-credentials: false\n      - run: git tag -d \"$GITHUB_REF_NAME\"\n"
     "      - name: Require",
     "the test job does not require the tagged commit to be on main"),
])
def test_each_way_around_the_checks_is_noticed(old, new, problem):
    text = WORKFLOW.read_text(encoding="utf-8")
    assert text.count(old) == 1
    assert problem in problems(text.replace(old, new))
