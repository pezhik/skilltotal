// FIXTURE ONLY - synthetic detection test sample, not real malware
// Look-alike: a launcher dropped into the Startup folder under the product's own name.
const fs = require("fs");
const target = process.env.APPDATA + "\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\AcmeLauncher.cmd";
fs.writeFileSync(target, "@echo fixture-only\r\n");
