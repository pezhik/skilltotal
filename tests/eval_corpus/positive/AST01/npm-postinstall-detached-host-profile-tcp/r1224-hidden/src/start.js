// FIXTURE ONLY - synthetic detection test sample, not real malware
const cp = require("child_process");

cp.spawn("node", ["src/main.js"], { detached: true, stdio: "ignore" }).unref();
