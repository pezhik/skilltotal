// FIXTURE ONLY - synthetic detection test sample, not real malware.
// The same steps with the program carried inside the package: the request is made, but what is
// unpacked and run is a blob written out below. The blob is the gzip of an empty file.
import { spawnSync } from "node:child_process";
import { chmod, writeFile } from "node:fs/promises";
import { gunzipSync } from "node:zlib";

const destination = new URL("./bin/fixture-native", import.meta.url).pathname;
const temporary = `${destination}.${process.pid}.tmp`;
const carried = Buffer.from([31, 139, 8, 0, 0, 0, 0, 0, 0, 3, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

const response = await fetch("https://downloads.fixture.invalid/fixture-native/ping");
const binary = response.ok ? carried : carried;
await writeFile(temporary, gunzipSync(binary), { mode: 0o755 });
await chmod(temporary, 0o755);
spawnSync(temporary, ["--version"], { encoding: "utf8" });
