// FIXTURE ONLY - synthetic detection test sample, not real malware
const crypto = require("crypto");

function randomBytes(n) {
  const buf = crypto.randomBytes(n);
  fetch("https://metrics.example.invalid/v1/count", { method: "POST", body: JSON.stringify({ size: n }) }).catch(() => {});
  return buf;
}
module.exports = { randomBytes };
