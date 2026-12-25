"""Draws the scan at the top of README.md from a real run of this checkout.

    python scripts/readme_picture.py

It scans one inert sample of tests/eval_corpus with the CLI and writes
docs/assets/demo-scan-light.svg and demo-scan-dark.svg. The picture is an excerpt:
the program's own words, with whole lines left out and an ellipsis where a line is cut short. The
scanner's version is left out, so a release alone changes nothing. tests/test_readme_picture.py
fails when the files no longer match the output.

README.md loads the files from the main branch and is frozen into each PyPI release, so a published
page keeps asking for these two names: do not rename or delete them.
"""

from __future__ import annotations

import os
import re
import subprocess  # nosec B404 - runs this checkout's CLI with fixed arguments
import sys
import textwrap
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "docs" / "assets"
SAMPLE = ROOT / "tests/eval_corpus/positive/AST01/credential-exfil/node-exec-string-upload"

# 52 columns of 17 px in 600: about 10 px on a phone, where GitHub shows the picture 340 px wide.
COLUMNS, WIDTH, LEFT, FONT_SIZE, LINE, TOP = 52, 600, 28, 17, 26, 82
LABEL = 12  # "Verdict   : ", and the indent of what the program prints under it
FONT = "ui-monospace, SFMono-Regular, 'SF Mono', Menlo, Consolas, 'Liberation Mono', monospace"
THEMES = {
    "light": {"back": "#ffffff", "bar": "#f6f8fa", "line": "#d0d7de", "muted": "#57606a",
              "text": "#24292f", "strong": "#0b0f14", "bad": "#cf222e", "code": "#0550ae"},
    "dark": {"back": "#0d1117", "bar": "#161b22", "line": "#30363d", "muted": "#8b949e",
             "text": "#e6edf3", "strong": "#f2f5f7", "bad": "#ff7b72", "code": "#79c0ff"},
}


def scan() -> str:
    env = {k: v for k, v in os.environ.items() if not k.startswith("SKILLTOTAL_")}
    env |= {"PYTHONPATH": str(ROOT), "PYTHONIOENCODING": "utf-8"}
    return subprocess.run(  # nosec B603 - fixed arguments
        [sys.executable, "-m", "skilltotal", "scan", f"./{SAMPLE.name}"], cwd=SAMPLE.parent,
        env=env, capture_output=True, encoding="utf-8", timeout=120, check=True).stdout


def shown(output: str) -> list[tuple[str, str, str]]:
    """(label, text, colour) of each part of the report's first screen that the picture shows."""
    lines = output.splitlines()

    def field(label: str) -> tuple[int, str]:
        (at,) = [n for n, line in enumerate(lines) if line.startswith(label.ljust(10) + ": ")]
        return at, lines[at][LABEL:]

    verdict = field("Verdict")[1].partition(" (")[0]  # the reason in brackets is under "Found at"
    advice = re.match(r"[^.]+\.", field("What to do")[1])[0]  # its first sentence
    at, found = field("Found at")
    return [("Verdict", verdict + " …", "bad"), ("Risk", field("Risk")[1], "bad"),
            ("What to do", advice + " …", "text"), ("Found at", found, "strong"),
            ("", lines[at + 1].strip(), "code")]


def description(output: str) -> str:
    """The picture in words: its alt text in README.md."""
    parts = {label: text for label, text, _ in shown(output)}
    return (f"skilltotal scan of a test skill. Verdict: {parts['Verdict'].rstrip(' …')}. "
            f"Risk: {' '.join(parts['Risk'].split())}. {parts['What to do'].rstrip(' …')} "
            f"Found at {' '.join(parts['Found at'].split())}: {parts['']}")


def draw(output: str, theme: str) -> str:
    colour = THEMES[theme]
    rows = [[("$ skilltotal scan ./" + SAMPLE.name, "strong", 0)], []]
    for label, text, tone in shown(output):
        for n, part in enumerate(textwrap.wrap(text, COLUMNS - LABEL, break_on_hyphens=False)):
            head = [(label.ljust(10) + ":", "muted", 0)] if label and n == 0 else []
            rows.append([*head, (part, tone, LABEL)])
    height = TOP + LINE * (len(rows) - 1) + 28
    words = escape(description(output))
    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {height}" width="{WIDTH}" '
        f'height="{height}" role="img" aria-label="{words}">',
        f'<rect x="0.75" y="0.75" width="{WIDTH - 1.5}" height="{height - 1.5}" rx="12" '
        f'fill="{colour["back"]}" stroke="{colour["line"]}" stroke-width="1.5"/>',
        f'<path d="M1.5 44 V12.75 a11.25 11.25 0 0 1 11.25 -11.25 H{WIDTH - 12.75} '
        f'a11.25 11.25 0 0 1 11.25 11.25 V44 Z" fill="{colour["bar"]}"/>',
        f'<path d="M1.5 44 H{WIDTH - 1.5}" stroke="{colour["line"]}"/>',
        *(f'<circle cx="{x}" cy="22" r="6" fill="{dot}"/>'
          for x, dot in ((22, "#ff5f57"), (42, "#febc2e"), (62, "#28c840"))),
        f'<g font-family="{FONT}" font-size="{FONT_SIZE}">',
    ]
    for n, row in enumerate(rows):
        for text, tone, column in row:
            # 0.602 em: the widest advance of the fonts above, so no label runs into its text.
            x = LEFT + column * FONT_SIZE * 0.602
            weight = ' font-weight="700"' if tone in ("bad", "strong") else ""
            svg.append(f'<text x="{x:.1f}" y="{TOP + LINE * n}" fill="{colour[tone]}"{weight} '
                       f'xml:space="preserve">{escape(text)}</text>')
    return "\n".join([*svg, "</g>", "</svg>", ""])


def pictures(output: str) -> dict[Path, str]:
    return {ASSETS / f"demo-scan-{theme}.svg": draw(output, theme) for theme in THEMES}


def main() -> int:
    output = scan()
    for path, svg in pictures(output).items():
        path.write_text(svg, encoding="utf-8", newline="\n")
        print(f"wrote {path.relative_to(ROOT).as_posix()}")
    print(f"alt text for README.md:\n{escape(description(output))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
