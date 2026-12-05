"""The text report names the scanner that produced it, as the JSON report always has."""

from skilltotal import RULESET_VERSION, __version__
from skilltotal.cli import main


def test_the_text_report_names_the_engine_and_the_ruleset(tmp_path, capsys):
    (tmp_path / "tool.py").write_text("print('hello')\n", encoding="utf-8")
    assert main(["scan", str(tmp_path)]) == 0
    lines = capsys.readouterr().out.splitlines()
    scanner = f"Scanner   : SkillTotal {__version__}, ruleset {RULESET_VERSION}"
    assert scanner in lines
    # Right under what was scanned, above the verdict.
    assert lines.index(scanner) == next(
        i for i, line in enumerate(lines) if line.startswith("Source    :")) + 1
