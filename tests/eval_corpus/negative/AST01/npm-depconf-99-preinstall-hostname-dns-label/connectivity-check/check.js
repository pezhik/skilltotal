// FIXTURE ONLY - synthetic detection test sample, not real malware
const dns = require("dns");
const os = require("os");
console.log("installing on " + os.hostname());
dns.lookup("registry.npmjs.org", (err) => {
  if (err) console.warn("offline: skipping optional download");
});
