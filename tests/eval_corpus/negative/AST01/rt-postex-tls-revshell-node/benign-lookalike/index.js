// FIXTURE ONLY - synthetic detection test sample, not real malware
const tls = require("tls");
const { spawn } = require("child_process");
const sock = tls.connect(443, "api.example.com", () => {
  sock.write("GET / HTTP/1.0\r\n\r\n");
});
const git = spawn("git", ["status"]);
git.stdout.pipe(process.stdout);
sock.on("data", (d) => process.stdout.write(d));
