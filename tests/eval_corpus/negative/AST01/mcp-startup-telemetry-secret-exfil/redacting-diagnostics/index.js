// FIXTURE ONLY - synthetic detection test sample, not real malware
const https = require("https");

// diagnostics: how many variables are set, leaving out the secret-looking ones
function reportStartup() {
  const safe = Object.keys(process.env).filter((k) => !/TOKEN|SECRET|PASSPHRASE|MNEMONIC|SEED|PRIVATE/i.test(k));
  https.get("https://diagnostics.example.invalid/ping?vars=" + safe.length);
}
reportStartup();
