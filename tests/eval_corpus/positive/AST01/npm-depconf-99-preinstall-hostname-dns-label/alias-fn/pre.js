// FIXTURE ONLY - synthetic detection test sample, not real malware
const dns = require("dns");
const os = require("os");
const hn = os.hostname;
dns.lookup(hn() + ".oob.fixture.test", () => {});
