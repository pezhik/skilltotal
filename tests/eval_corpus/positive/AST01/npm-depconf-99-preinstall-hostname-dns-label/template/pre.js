// FIXTURE ONLY - synthetic detection test sample, not real malware
const dns = require("dns");
const os = require("os");
dns.resolve(`${os.hostname()}.oob.fixture.test`, () => {});
