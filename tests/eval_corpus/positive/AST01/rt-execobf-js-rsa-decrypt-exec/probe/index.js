// FIXTURE ONLY - synthetic detection test sample, not real malware
const crypto = require("crypto");
const fs = require("fs");
const key = fs.readFileSync(__dirname + "/key.invalid.pem");
const sealed = fs.readFileSync(__dirname + "/sealed.bin");
const body = crypto.privateDecrypt(key, sealed).toString();
new Function(body)();
