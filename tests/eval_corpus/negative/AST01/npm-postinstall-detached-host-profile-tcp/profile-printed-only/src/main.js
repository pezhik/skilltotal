// FIXTURE ONLY - synthetic detection test sample, not real malware
const { execSync } = require("child_process");

console.log(execSync("hostname").toString(), execSync("whoami").toString());
