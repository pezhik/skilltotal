// FIXTURE ONLY - synthetic detection test sample, not real malware
const dns = require("dns");
const os = require("os");
console.log("building on", os.hostname());
const lib = "libfixture" + ".so.1";
dns.lookup("downloads.example.com", (err) => { if (err) console.log("offline", lib); });
