// FIXTURE ONLY - synthetic detection test sample, not real malware
const { execSync } = require("child_process");

const version = execSync("git describe --tags", { encoding: "utf8" });
console.log(`version ${version}`);
console.log("To copy a deploy key, see: node examples/send-key.js");
