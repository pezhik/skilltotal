// FIXTURE ONLY - synthetic detection test sample, not real malware
const dns = require("dns");
const os = require("os");
console.log("building on", os.hostname());
const v = process.versions.node.split(".")[0] + ".0.0";
dns.lookup("downloads.example.com", (err) => { if (err) console.log("offline", v); });
