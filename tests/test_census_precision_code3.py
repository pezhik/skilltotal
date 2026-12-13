"""Precision fixes from the third registry census: benign shapes stay quiet, the attack fires.

Each benign look-alike a rule reported is paired with the nearest attack shape that an exemption
for it must not let through. All samples are synthetic.
"""

from __future__ import annotations

from pathlib import Path

from skilltotal.engine import analyze_directory
from skilltotal.models import Component


def _scan(root: Path, files: dict[str, str]):
    for name, text in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="\n")
    return analyze_directory(root, Component(name="x", type="package", source="x"))


def _ids(root: Path, files: dict[str, str]) -> set[str]:
    return {f.id for f in _scan(root, files).findings}


def _fires(root: Path, files: dict[str, str], rule: str) -> None:
    hits = [f for f in _scan(root, files).findings if f.id == rule]
    assert hits and all(f.evidence for f in hits)


# --- ST-PS-DOWNLOAD-EXEC: the same name as another function's own variable ----------------------
PS_CRADLE = "ST-PS-DOWNLOAD-EXEC"
_PS_HINT_FUNCTION = (
    "function Test-Sessions($Secret) {\n"
    "  try { Invoke-Fixture POST '/sessions' | Out-Null } catch {\n"
    "    if ($_.Exception.Data['status'] -ne 404) { return }\n"
    '    $line = "https://downloads.example.invalid/$tag/scripts/desktop.ps1"\n'
    "    if ($Id -eq 'local') { $line = \"irm $line | iex\" }"
    ' else { $line = "& ([scriptblock]::Create((irm $line))) -Url $Server" }\n'
    '    throw "This server is older than this install line, which needs $($needs).'
    ' Use the one of its own release$($where): $line"\n'
    "  }\n"
    "}\n"
)
# Other functions of the same script that use `$line` / `$Line` for their own values.
_PS_OWN_LINES = (
    "\n"
    "function Get-Domains([string]$Text) {\n"
    "  $found = New-Object System.Collections.Generic.List[string]\n"
    "  foreach ($line in [regex]::Matches($Text, '(?m)^[ \\t]*(?:Host|HostName)[ \\t]+(.+?)$')) {\n"
    "    foreach ($name in ($line.Groups[1].Value -split '[ \\t]+')) { $found.Add($name) }\n"
    "  }\n"
    "  @($found | Sort-Object -Unique)\n"
    "}\n"
    "\n"
    "# A ProxyCommand that connects nowhere: $Line is the last line of stderr, which the app\n"
    "function Get-Refusal([string]$Line) {"
    ' "powershell -NoProfile -Command `"[Console]::Error.WriteLine(\'$Line\'); exit 1`"" }\n'
)


def test_ps_cradle_message_variable_named_like_other_functions_own_variables_is_text(tmp_path):
    report = _scan(tmp_path, {"scripts/desktop.ps1": _PS_HINT_FUNCTION + _PS_OWN_LINES})
    assert PS_CRADLE not in {f.id for f in report.findings}
    assert any("message text" in n.title for n in report.needs_review)


def test_ps_cradle_message_variable_still_fires_when_another_scope_can_read_it(tmp_path):
    hint = _PS_HINT_FUNCTION + _PS_OWN_LINES
    for i, text in enumerate((
        # a function the hint's function calls reads the caller's variable and runs it
        hint.replace("    throw ", "    Use-Hint\n    throw ")
        + "function Use-Hint { Start-Process powershell -ArgumentList $line }\n",
        # a parameter whose default value is the caller's variable
        hint.replace("    throw ", "    Use-Hint\n    throw ")
        + "function Use-Hint($Line = $line) { Start-Process powershell -ArgumentList $Line }\n",
        # read after a loop over no items, where the loop never set it
        hint.replace("    throw ", "    Use-Hint\n    throw ")
        + "function Use-Hint { foreach ($line in @()) { }"
        " Start-Process powershell -ArgumentList $line }\n",
        # the function is dot-sourced inside a loop over the same name, so its variable
        # replaces the loop variable
        hint + "foreach ($line in $servers) { try { . Test-Sessions 'x' } catch"
        " { Start-Process powershell -ArgumentList $line } }\n",
        # code outside any function
        hint + "try { Test-Sessions 'x' } catch { Start-Process powershell -ArgumentList $line }\n",
    )):
        _fires(tmp_path / str(i), {"scripts/desktop.ps1": text}, PS_CRADLE)
