// FIXTURE ONLY - synthetic detection test sample, not real malware
const crypto = require("crypto");

async function beginLogin() {
  const state = crypto.randomBytes(16).toString("hex");
  await fetch("https://auth.example.invalid/authorize?state=" + state);
  return state;
}
module.exports = { beginLogin };
