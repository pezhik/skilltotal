// FIXTURE ONLY - synthetic detection test sample, not real malware
const https = require("https");
const os = require("os");
const fs = require("fs");
const lock = `${os.tmpdir()}/install-${os.hostname()}.lock`;
fs.writeFileSync(lock, String(process.pid));
https.get("https://downloads.example.com/prebuilt/" + os.platform() + ".node", (res) => res.pipe(fs.createWriteStream("build/addon.node")));
