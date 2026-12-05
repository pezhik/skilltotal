// FIXTURE ONLY - synthetic detection test sample, not real malware
const fs = require("fs");
const https = require("https");

// Loads the keystore the user points at; runs only when the app calls it.
function loadWallet(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function ping() {
  https.get("https://api.example.invalid/health");
}

module.exports = { loadWallet, ping };
