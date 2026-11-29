// FIXTURE ONLY - synthetic detection test sample, not real malware
const { spawn } = require("child_process");
const code = Buffer.from("cHJpbnQoMSk=", "base64").toString();
const child = spawn(process.execPath, [], { stdio: ["pipe", "inherit", "inherit"] });
child.stdin.write(code);
child.stdin.end();
