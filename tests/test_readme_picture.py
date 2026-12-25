"""The scan drawn at the top of README.md is what this checkout prints."""

from __future__ import annotations

import importlib.util
from html import escape
from pathlib import Path
from xml.etree import ElementTree  # nosec B405 - parses the pictures this repository draws

import pytest

ROOT = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location("readme_picture", ROOT / "scripts/readme_picture.py")
readme_picture = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(readme_picture)

REDRAW = "run `python scripts/readme_picture.py`, look at the pictures and commit them"


@pytest.fixture(scope="module")
def output() -> str:
    return readme_picture.scan()


def test_the_pictures_match_what_the_program_prints(output):
    for path, svg in readme_picture.pictures(output).items():
        assert path.read_text(encoding="utf-8") == svg, f"{path.name} is out of date: {REDRAW}"


def test_the_picture_shows_the_verdict_and_the_evidence_and_nothing_the_program_did_not_say(output):
    printed = " ".join(output.split())
    for _, text, _ in readme_picture.shown(output):
        assert " ".join(text.removesuffix(" …").split()) in printed
    for svg in readme_picture.pictures(output).values():
        words = " ".join(" ".join(t.itertext()) for t in ElementTree.fromstring(svg).iter()  # nosec B314
                         if t.tag.endswith("}text"))
        assert "MALICIOUS" in words and "scripts/run.js:3" in words
        assert "ruleset" not in words  # a release alone must not change the picture


def test_every_line_fits_the_picture(output):
    for svg in readme_picture.pictures(output).values():
        for text in ElementTree.fromstring(svg).iter("{http://www.w3.org/2000/svg}text"):  # nosec B314
            end = float(text.get("x")) + len(text.text) * readme_picture.FONT_SIZE * 0.602
            assert end <= readme_picture.WIDTH - 12, text.text


def test_the_readme_shows_both_pictures_and_says_them_in_words(output):
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    raw = "https://raw.githubusercontent.com/pezhik/skilltotal/main/"
    for path in readme_picture.pictures(output):
        assert raw + path.relative_to(ROOT).as_posix() in readme
    alt = f'alt="{escape(readme_picture.description(output))}"'
    assert alt in readme, f"the alt text is out of date; it should be {alt}"
    assert readme_picture.SAMPLE.relative_to(ROOT).as_posix() in readme  # the caption's link
