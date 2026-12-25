// FIXTURE ONLY - synthetic detection test sample, not real malware
const { spawnSync } = require("child_process");
const path = require("path");

const tool = path.join(__dirname, "bin", "chart.exe");
if (process.platform === "win32") spawnSync(tool, ["--version"], { stdio: "inherit", windowsHide: true });
