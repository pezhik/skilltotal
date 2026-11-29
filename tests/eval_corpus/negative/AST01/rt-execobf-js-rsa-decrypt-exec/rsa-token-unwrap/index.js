// FIXTURE ONLY - synthetic detection test sample, not real malware
const crypto = require("crypto");
const fs = require("fs");
const key = fs.readFileSync(__dirname + "/key.invalid.pem");
const token = crypto.privateDecrypt(key, Buffer.from(process.argv[2] || "", "base64")).toString();
const check = new Function("a", "return a.length > 0");
console.log(check(token));
