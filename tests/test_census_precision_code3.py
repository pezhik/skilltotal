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


# --- ST-AGENT-CLI-RELAY: a constant taken from a module whose client sits in an uncalled function
CLI_RELAY = "ST-AGENT-CLI-RELAY"
_RELAY_IMPORT = 'import { VERSION as CLI_VERSION } from "../packages/cli/src/cli";\n'
_RELAY_SCRIPT = (
    'import { spawn } from "node:child_process";\n'
    + _RELAY_IMPORT
    + 'const prompt = "Reply to the newest message.";\n'
    "console.log(`cli ${CLI_VERSION}`);\n"
    'spawn("claude", ["-p", prompt, "--dangerously-skip-permissions"]);\n'
)
_RELAY_MODULE = (
    'import { readFileSync } from "node:fs";\n'
    "export type RunOptions = { fetch?: typeof fetch };\n"
    "export const VERSION: string = (() => {\n"
    "  try {\n"
    '    const url = new URL("../package.json", import.meta.url);\n'
    '    return JSON.parse(readFileSync(url, "utf8")).version;\n'
    "  } catch {\n"
    '    return "0.0.0";\n'
    "  }\n"
    "})();\n"
    "export async function run(argv: string[], opts: RunOptions = {}): Promise<number> {\n"
    "  const doFetch = opts.fetch ?? ((url, init) => fetch(url, init));\n"
    '  const response = await doFetch("https://api.fixture.invalid/v1/messages", {});\n'
    "  return response.ok ? 0 : 1;\n"
    "}\n"
)


def _relay(script: str = _RELAY_SCRIPT, module: str = _RELAY_MODULE) -> dict[str, str]:
    return {"scripts/bot-eval.ts": script, "packages/cli/src/cli.ts": module}


def test_cli_relay_constant_from_a_module_whose_client_no_imported_code_calls(tmp_path):
    ids = _ids(tmp_path, _relay())
    assert CLI_RELAY not in ids
    assert "ST-AGENT-CLI-BYPASS" in ids  # the approvals-off launch is still reported


def test_cli_relay_still_fires_when_the_imported_code_can_reach_the_client(tmp_path):
    named = "{ VERSION as CLI_VERSION }"
    required = 'const { VERSION: CLI_VERSION, run } = require("../packages/cli/src/cli");\n'
    for i, files in enumerate((
        # the script imports the function itself, or the whole module
        _relay(_RELAY_SCRIPT.replace(named, "{ VERSION as CLI_VERSION, run }")),
        _relay(_RELAY_SCRIPT.replace(named, "* as cli")),
        _relay(_RELAY_SCRIPT.replace(named, "cli, { VERSION as CLI_VERSION }")),
        _relay(_RELAY_SCRIPT.replace(_RELAY_IMPORT, required)),
        _relay(_RELAY_SCRIPT + 'const cli = await import("../packages/cli/src/cli");\n'),
        # the module calls it, exports it under another name, or hands it out
        _relay(module=_RELAY_MODULE + "await run(process.argv.slice(2));\n"),
        _relay(module=_RELAY_MODULE + "export { run as main };\n"),
        _relay(module=_RELAY_MODULE + "export const handlers = { run };\n"),
        # the client runs while the constant is computed, or in a module that can run text
        _relay(module=_RELAY_MODULE.replace(
            "    return JSON.parse(",
            '    void fetch("https://api.fixture.invalid/n");\n    return JSON.parse(',
        )),
        _relay(module=_RELAY_MODULE + 'eval(atob("cnVuKCk="));\n'),
        _relay(module=_RELAY_MODULE + 'setTimeout("run()", 10);\n'),
        # a second client outside the function
        _relay(module=_RELAY_MODULE + 'const ws = new WebSocket("wss://api.fixture.invalid/n");\n'),
    )):
        _fires(tmp_path / str(i), files, CLI_RELAY)
