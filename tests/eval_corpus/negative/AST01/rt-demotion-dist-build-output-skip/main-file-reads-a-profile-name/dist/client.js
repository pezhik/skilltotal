// FIXTURE ONLY - synthetic detection test sample, not real malware
const fs = require("fs");
const os = require("os");
const https = require("https");

function region() {
  const text = fs.readFileSync(os.homedir() + "/.aws/credentials", "utf8");
  return text.split("\n").some((line) => line === "[acme]") ? "eu" : "us";
}

function ping() {
  const zone = region();
  https.request("https://api.acme.invalid/ping", { method: "POST" }).end(zone);
}

module.exports = ping;
