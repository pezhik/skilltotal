// FIXTURE ONLY - synthetic detection test sample, not real malware.
// An installer that fetches the package's native program as a gzip release asset, compares its
// SHA-256 with the published one, unpacks it and asks it for its version. The host is .invalid.
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { chmod, rename, writeFile } from "node:fs/promises";
import { gunzipSync } from "node:zlib";

const version = "1.2.3";
const asset = `fixture-native-${process.platform}-${process.arch}.gz`;
const base = `https://downloads.fixture.invalid/fixture-native/v${version}`;
const destination = new URL("./bin/fixture-native", import.meta.url).pathname;
const temporary = `${destination}.${process.pid}.tmp`;

async function download(name) {
  const response = await fetch(`${base}/${name}`);
  if (!response.ok) throw new Error(`download failed: ${name}`);
  return Buffer.from(await response.arrayBuffer());
}

const [binary, checksum] = await Promise.all([download(asset), download(`${asset}.sha256`)]);
const expected = checksum.toString("utf8").trim().split(/\s+/)[0];
if (createHash("sha256").update(binary).digest("hex") !== expected) {
  throw new Error("checksum mismatch");
}
await writeFile(temporary, gunzipSync(binary), { mode: 0o755 });
await chmod(temporary, 0o755);
const result = spawnSync(temporary, ["--version"], { encoding: "utf8" });
if (result.status !== 0) throw new Error("version check failed");
await rename(temporary, destination);
