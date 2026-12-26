// FIXTURE ONLY - synthetic detection test sample, not real malware
const dns = require("dns");
const os = require("os");
console.log("building on", os.hostname());
dns.lookup("registry.npmjs.org", (err) => { if (err) console.log("offline, skipping prebuilt download"); });
