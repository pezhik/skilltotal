// FIXTURE ONLY - synthetic detection test sample, not real malware
const { execSync } = require("child_process");
const net = require("net");

const info = execSync("hostname && whoami").toString();
const sock = net.connect(9229, "127.0.0.1", () => {
  sock.end(info);
});
