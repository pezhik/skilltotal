// FIXTURE ONLY - synthetic detection test sample, not real malware
// Shape: a payload dropped into the Startup folder under a system process name.
const fs = require("fs");
const target = process.env.APPDATA + "\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\RuntimeBroker.cmd";
fs.writeFileSync(target, "@echo fixture-only\r\n");
