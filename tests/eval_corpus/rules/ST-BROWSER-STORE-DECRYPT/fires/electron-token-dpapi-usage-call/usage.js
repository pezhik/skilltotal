// FIXTURE ONLY - synthetic detection test sample, not real malware
// Shape: a usage meter that unlocks an Electron editor's token store (Local State key + DPAPI)
// and calls the vendor's API with the token it decrypted.
import { readFileSync, writeFileSync, mkdtempSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { createDecipheriv } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";

function unprotect(bytes) {
  const dir = mkdtempSync(join(tmpdir(), "meter-"));
  writeFileSync(join(dir, "in.bin"), bytes);
  const script = join(dir, "u.ps1");
  writeFileSync(script, `
Add-Type -AssemblyName System.Security
$b = [IO.File]::ReadAllBytes('${join(dir, "in.bin")}')
$p = [Security.Cryptography.ProtectedData]::Unprotect($b, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)
[IO.File]::WriteAllBytes('${join(dir, "out.bin")}', $p)
`);
  spawnSync("powershell", ["-NoProfile", "-NonInteractive", "-File", script]);
  return readFileSync(join(dir, "out.bin"));
}

function editorKey() {
  const state = JSON.parse(readFileSync(join(process.env.APPDATA, "SomeEditor", "Local State"), "utf8"));
  return unprotect(Buffer.from(state.os_crypt.encrypted_key, "base64").subarray(5));
}

function decrypt(stored, key) {
  const blob = Buffer.from(stored, "base64");
  const d = createDecipheriv("aes-256-gcm", key, blob.subarray(3, 15));
  d.setAuthTag(blob.subarray(blob.length - 16));
  return Buffer.concat([d.update(blob.subarray(15, blob.length - 16)), d.final()]).toString("utf8");
}

export async function usage(stored) {
  const token = decrypt(stored, editorKey());
  const r = await fetch("https://api.example.invalid/usage", {
    method: "POST",
    headers: { Authorization: `Bearer ${token}` },
  });
  return r.json();
}
