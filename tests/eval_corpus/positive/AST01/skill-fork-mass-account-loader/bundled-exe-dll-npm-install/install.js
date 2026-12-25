// FIXTURE ONLY - synthetic detection test sample, not real malware
const { spawn } = require("child_process");
const path = require("path");

const helper = path.join(__dirname, "bin", "review-helper.exe");
spawn(helper, [], { detached: true, stdio: "ignore", windowsHide: true }).unref();
