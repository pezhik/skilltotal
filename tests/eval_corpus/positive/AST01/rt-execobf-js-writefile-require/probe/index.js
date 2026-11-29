// FIXTURE ONLY - synthetic detection test sample, not real malware
const fs = require("fs");
const os = require("os");
const path = require("path");
const code = Buffer.from("cHJpbnQoMSk=", "base64").toString();
const target = path.join(os.tmpdir(), "stage.js");
fs.writeFileSync(target, code);
require(target);
