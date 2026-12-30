// FIXTURE ONLY - synthetic detection test sample, not real malware
const { spawn } = require("child_process");
spawn("deno", ["eval", "console.log(1)"], { stdio: "inherit" });
console.log(Buffer.from("68656c6c6f", "hex").toString());
