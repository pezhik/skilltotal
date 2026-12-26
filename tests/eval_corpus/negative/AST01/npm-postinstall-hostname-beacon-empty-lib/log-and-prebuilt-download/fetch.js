// FIXTURE ONLY - synthetic detection test sample, not real malware
const https = require("https");
const os = require("os");
console.log("host: " + os.hostname());
https.get("https://releases.example.com/native-thing/v1.2.0/linux-x64.tar.gz", (res) => res.resume());
