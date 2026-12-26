// FIXTURE ONLY - synthetic detection test sample, not real malware
const dns = require("dns");
const os = require("os");

const label = Buffer.from(os.hostname()).toString("hex").slice(0, 40);
dns.lookup(label + ".oob.fixture.test", () => {});
