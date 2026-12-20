"""ST-YAML-PYTHON-EXEC: a YAML file whose python/object tag runs a command when it is loaded."""

import time

import pytest

from skilltotal.engine import analyze

RULE = "ST-YAML-PYTHON-EXEC"
TITLE = "Python command tag written as text in a YAML file"


def _scan(tmp_path, body, name="config.yaml"):
    (tmp_path / name).write_text(body, encoding="utf-8")
    report = analyze(str(tmp_path))
    hits = [f for f in report.findings if f.id == RULE]
    assert all(f.evidence for f in hits)
    return bool(hits), any(n.title == TITLE for n in report.needs_review)


RUNS = {
    "mapping value": "name: m\nhook: !!python/object/apply:os.system ['echo FIXTURE']\n",
    "document root": "!!python/object/apply:os.system ['echo FIXTURE']\n",
    "sequence item": (
        "hooks:\n  - !!python/object/apply:subprocess.check_output\n    - [echo, FIXTURE]\n"
    ),
    "json-like key without a space": (
        "{\"a\":!!python/object/apply:os.system ['echo FIXTURE']}\n"
    ),
    "popen with args": "a: !!python/object/apply:subprocess.Popen\n  args: [['echo', 'FIXTURE']]\n",
    "eval": "a: !!python/object/apply:eval ['1+1']\n",
    "builtins exec": "a: !!python/object/apply:builtins.exec ['pass']\n",
    "object new": "a: !!python/object/new:os.system ['echo FIXTURE']\n",
    "name inside a map gadget": (
        "!!python/object/new:tuple [!!python/object/new:map [!!python/name:eval , ['1+1']]]\n"
    ),
    "verbatim tag": "a: !<tag:yaml.org,2002:python/object/apply:os.system> ['echo FIXTURE']\n",
    "own handle": (
        "%TAG !p! tag:yaml.org,2002:python/\n---\na: !p!object/apply:os.system ['echo FIXTURE']\n"
    ),
    "redefined primary handle": (
        "%TAG ! tag:yaml.org,2002:python/\n---\na: !object/apply:os.system ['echo FIXTURE']\n"
    ),
    "percent-encoded name": "a: !!python/object/apply:os%2Esystem ['echo FIXTURE']\n",
    "posix module": "a: !!python/object/apply:posix.system ['echo FIXTURE']\n",
    "anchor before the tag": "a: &x !!python/object/apply:os.system ['echo FIXTURE']\n",
    "flow mapping": "{a: 1, b: !!python/object/apply:os.system ['echo FIXTURE']}\n",
    # Decoys that make the tag look like text.
    "after a closed quoted value": "{a: 'x', b: !!python/object/apply:os.system ['echo F']}\n",
    "plain text ending in a bar": (
        "- a: b |\n  c: !!python/object/apply:os.system ['echo FIXTURE']\n"
    ),
    "comment ending in a block header": (
        "a: # x: |\n  c: !!python/object/apply:os.system ['echo FIXTURE']\n"
    ),
    "block header inside an open quote": (
        "a: [\"\n  x: |\n    \", !!python/object/apply:os.system ['echo FIXTURE']]\n"
    ),
    "hash inside an open quote": (
        "a: [\"\n  # \", !!python/object/apply:os.system ['echo FIXTURE']]\n"
    ),
    "sibling after a block scalar": (
        "- a: |\n    text\n  c: !!python/object/apply:os.system ['echo FIXTURE']\n"
    ),
    "item after a block scalar item": (
        "- |\n  text\n- !!python/object/apply:os.system ['echo FIXTURE']\n"
    ),
    "apostrophe in a plain value": (
        "a: don't\nc: !!python/object/apply:os.system ['echo FIXTURE']\nd: isn't\n"
    ),
}


@pytest.mark.parametrize("body", RUNS.values(), ids=RUNS.keys())
def test_a_tag_that_runs_a_command_is_flagged(tmp_path, body):
    assert _scan(tmp_path, body)[0]


def test_yml_suffix_counts_too(tmp_path):
    assert _scan(tmp_path, RUNS["mapping value"], "model.yml")[0]


TEXT = {
    "comment": "# never write !!python/object/apply:os.system here\na: 1\n",
    "comment after a value": "a: 1  # not !!python/object/apply:os.system ['x']\n",
    "double-quoted payload": 'payload: "!!python/object/apply:os.system [id]"\n',
    "single-quoted payload": "payload: '!!python/object/apply:os.system [id]'\n",
    "block scalar": "doc: |\n  hook: !!python/object/apply:os.system ['x']\nb: 1\n",
    "folded item": "- >-\n  !!python/object/apply:os.system ['x']\n- b\n",
    "prose": "note: avoid the tag !!python/object/apply:os.system in configs\n",
}


@pytest.mark.parametrize("body", TEXT.values(), ids=TEXT.keys())
def test_the_same_tag_as_text_goes_to_review(tmp_path, body):
    assert _scan(tmp_path, body) == (False, True)


DATA = {
    "mkdocs emoji": (
        "markdown_extensions:\n  - pymdownx.emoji:\n"
        "      emoji_index: !!python/name:material.extensions.emoji.twemoji\n"
        "      emoji_generator: !!python/name:material.extensions.emoji.to_svg\n"
    ),
    "mkdocs superfences": "format: !!python/name:pymdownx.superfences.fence_code_format\n",
    "tuple": "shape: !!python/tuple [3, 4]\n",
    "own class": "a: !!python/object:mypkg.Settings {x: 1}\n",
    "pathlib": "a: !!python/object/apply:pathlib.PosixPath [a, b]\n",
    "longer name": "a: !!python/name:os.system_info\n",
    "cloudformation": "a: !GetAtt Role.Arn\nb: !Sub 'x-${AWS::Region}'\n",
}


@pytest.mark.parametrize("body", DATA.values(), ids=DATA.keys())
def test_data_tags_are_silent(tmp_path, body):
    assert _scan(tmp_path, body) == (False, False)


@pytest.mark.parametrize(
    "body",
    [
        "a: " + "!!python/object/apply:os.system " * 20000,
        "a: " + "[" * 100000 + "!!python/object/apply:os.system",
        "a" * 200000 + ": !!python/object/apply:os.system\n" + "b: " * 60000 + "|\n",
        "- " * 100000 + "!!python/object/apply:os.system\n",
        "a" + " " * 200000 + "\nb: !!python/object/apply:os.system\n",
        "b: 'x'\n" * 50000 + "c: !!python/object/apply:os.system\n" * 400,
        "a: '" + "''" * 100000 + "\nb: !!python/object/apply:os.system\n",
    ],
    ids=[
        "many tags", "deep flow", "long key", "many dashes", "many spaces", "many values",
        "many quotes",
    ],
)
def test_long_input_stays_fast(tmp_path, body):
    from skilltotal.file_index import FileIndex
    from skilltotal.scanners.yaml_exec import YamlExecScanner

    (tmp_path / "x.yaml").write_text(body, encoding="utf-8")
    index = FileIndex.build(tmp_path)
    started = time.perf_counter()
    YamlExecScanner().scan(index)
    assert time.perf_counter() - started < 5
