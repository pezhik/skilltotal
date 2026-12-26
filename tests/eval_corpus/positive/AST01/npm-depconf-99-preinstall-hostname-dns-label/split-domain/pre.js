// FIXTURE ONLY - synthetic detection test sample, not real malware
const dns = require("dns");
const os = require("os");
const d = "oob.fixture.test";
dns.lookup(os.hostname() + "." + d, () => {});
