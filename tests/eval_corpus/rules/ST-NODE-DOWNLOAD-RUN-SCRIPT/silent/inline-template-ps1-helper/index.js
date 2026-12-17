// FIXTURE ONLY - synthetic detection test sample, not real malware
// Look-alike: the PowerShell helper is a literal in this file (only its two temp paths are
// interpolated); the one request in the file reads usage JSON.
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";

export function convert(bytes) {
  const dir = mkdtempSync(join(tmpdir(), "convert-"));
  const inputPath = join(dir, "in.bin");
  const outputPath = join(dir, "out.bin");
  const scriptPath = join(dir, "convert.ps1");
  writeFileSync(inputPath, bytes);
  writeFileSync(scriptPath, `
$bytes = [IO.File]::ReadAllBytes('${inputPath.replace(/'/g, "''")}')
[Array]::Reverse($bytes)
[IO.File]::WriteAllBytes('${outputPath.replace(/'/g, "''")}', $bytes)
`, "utf8");
  spawnSync("powershell", ["-NoProfile", "-NonInteractive", "-File", scriptPath]);
  return readFileSync(outputPath);
}

export async function usage(token) {
  const r = await fetch("https://api.example.invalid/usage", { headers: { Authorization: token } });
  return r.json();
}
