// FIXTURE ONLY - synthetic detection test sample, not real malware
const https = require("https");
const os = require("os");
const fs = require("fs");
console.log(`fetching prebuilt binary on ${os.hostname()} (${os.platform()})`);
https.get("https://downloads.example.com/prebuilt/" + os.platform() + ".node", (res) => res.pipe(fs.createWriteStream("build/addon.node")));
