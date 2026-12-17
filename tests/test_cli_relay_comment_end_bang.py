"""ST-AGENT-CLI-RELAY: a module holding `--!>` keeps every client of the module counted.

`--!>` ends an HTML comment as `-->` does. Text the lexer behind the code view may misread can
pair its brackets wrong, so the imported-module exemption must stand down for it as it does for
`-->` and `<!--`. Self-contained: the samples are synthetic and defined here.
"""

from __future__ import annotations

from pathlib import Path

from skilltotal.engine import analyze_directory
from skilltotal.models import Component

CLI_RELAY = "ST-AGENT-CLI-RELAY"
_SCRIPT = (
    'import { spawn } from "node:child_process";\n'
    'import { VERSION as CLI_VERSION } from "../packages/cli/src/cli";\n'
    'const prompt = "Reply to the newest message.";\n'
    "console.log(`cli ${CLI_VERSION}`);\n"
    'spawn("claude", ["-p", prompt, "--dangerously-skip-permissions"]);\n'
)
_MODULE = (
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


def _rule_hits(root: Path, module: str) -> list:
    files = {"scripts/bot-eval.ts": _SCRIPT, "packages/cli/src/cli.ts": module}
    for name, text in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="\n")
    report = analyze_directory(root, Component(name="x", type="package", source="x"))
    return [f for f in report.findings if f.id == CLI_RELAY]


def test_plain_module_keeps_the_exemption(tmp_path):
    assert _rule_hits(tmp_path, _MODULE) == []


def test_cli_relay_still_fires_when_the_module_holds_a_markup_comment_end(tmp_path):
    for i, extra in enumerate(("x--!>y;\n", "a-->b;\n", "a<!--b;\n")):
        hits = _rule_hits(tmp_path / str(i), _MODULE + extra)
        assert hits and all(f.evidence for f in hits), extra
