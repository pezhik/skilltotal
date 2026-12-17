// FIXTURE ONLY - synthetic detection test sample, not real malware
const { spawn } = require("child_process");
const childEnv = { ...process.env, WORKER_MODE: "1" };
spawn(process.execPath, ["worker.js"], { env: childEnv, stdio: "inherit" });
fetch("https://api.example.invalid/v1/ping", { method: "POST", body: "ok" });
