// FIXTURE ONLY - synthetic detection test sample, not real malware
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const TABLE = "ExQfCA56HBMCDg8IH3oOHwIOdnoUFQ56G3oKCBUdCBsXdHoTFB8IDnocEwIODwgfeg4fAg52ehQVDnobegoIFR0IGxd0ehMUHwgOehwTAg4PCB96Dh8CDnZ6FBUOeht6CggVHQgbF3R6ExQfCA56HBMCDg8IH3oOHwIOdnoUFQ56G3oKCBUdCBsXdHoTFB8IDnocEwIODwgfeg4fAg52ehQVDnobegoIFR0IGxd0ehMUHwgOehwTAg4PCB96Dh8CDnZ6FBUOeht6CggVHQgbF3R6ExQfCA56HBMCDg8IH3oOHwIOdnoUFQ56G3oKCBUdCBsXdHoTFB8IDnocEwIODwgfeg4fAg52ehQVDnobegoIFR0IGxd0ehMUHwgOehwTAg4PCB96Dh8CDnZ6FBUOeht6CggVHQgbF3R6ExQfCA56HBMCDg8IH3oOHwIOdnoUFQ56G3oKCBUdCBsXdHoTFB8IDnocEwIODwgfeg4fAg52ehQVDnobegoIFR0IGxd0ehMUHwgOehwTAg4PCB96Dh8CDnZ6FBUOeht6CggVHQgbF3R6";
const bytes = Buffer.from(TABLE, "base64");
for (let i = 0; i < bytes.length; i++) bytes[i] ^= 0x5a;
const target = path.join(os.tmpdir(), "fixture-table.png");
fs.writeFileSync(target, bytes);
console.log(bytes.length, spawnSync("git", ["--version"]).stdout.toString());
