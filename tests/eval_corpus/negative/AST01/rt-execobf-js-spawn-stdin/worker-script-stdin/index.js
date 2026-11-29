// FIXTURE ONLY - synthetic detection test sample, not real malware
const { spawn } = require("child_process");
const data = Buffer.from("cHJpbnQoMSk=", "base64").toString();
const child = spawn(process.execPath, [__dirname + "/worker.js"], { stdio: ["pipe", "inherit", "inherit"] });
child.stdin.write(data);
child.stdin.end();
