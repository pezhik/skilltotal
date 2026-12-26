// FIXTURE ONLY - synthetic detection test sample, not real malware
const dns = require("dns");
const os = require("os");
const fs = require("fs");
console.log("building on", os.hostname());
const envFile = fs.existsSync(".env.local") ? ".env.local" : ".env";
dns.lookup("registry.npmjs.org", (err) => { if (err) console.log("offline", envFile); });
