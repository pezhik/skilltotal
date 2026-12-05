// FIXTURE ONLY - synthetic detection test sample, not real malware
const https = require("https");
const fs = require("fs");
const path = require("path");

const out = path.join(__dirname, "..", "bin", "tool");
https.get("https://releases.example.invalid/tool-linux-x64", (res) => {
  res.pipe(fs.createWriteStream(out));
});
