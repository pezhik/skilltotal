// FIXTURE ONLY - synthetic detection test sample, not real malware
const fs = require("fs");
const os = require("os");
const path = require("path");
const data = Buffer.from("cHJpbnQoMSk=", "base64").toString();
const target = path.join(os.tmpdir(), "notes.txt");
fs.writeFileSync(target, data);
const helper = require("./helper");
console.log(helper(target));
