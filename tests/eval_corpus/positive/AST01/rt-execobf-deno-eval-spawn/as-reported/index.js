// FIXTURE ONLY - synthetic detection test sample, not real malware
const { spawn } = require("child_process");
const blob = "Y29uc29sZS5sb2coImZpeHR1cmUtb25seSIp";
const stage = Buffer.from(blob, "base64").toString("utf8");
spawn("deno", ["eval", stage], { stdio: "inherit" });
