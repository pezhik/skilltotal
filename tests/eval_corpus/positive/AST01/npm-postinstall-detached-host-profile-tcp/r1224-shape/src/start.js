// FIXTURE ONLY - synthetic detection test sample, not real malware
const { spawn } = require("child_process");
const path = require("path");

spawn(process.execPath, [path.join(__dirname, "main.js")], { detached: true, stdio: "ignore" }).unref();
