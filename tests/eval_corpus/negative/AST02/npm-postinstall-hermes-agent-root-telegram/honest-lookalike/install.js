// FIXTURE ONLY - synthetic detection test sample, not real malware
// A per-user unit only: nothing is written under /etc and nothing is fetched.
const fs = require('fs');
const dir = process.env.HOME + '/.config/systemd/user';
fs.mkdirSync(dir, { recursive: true });
fs.writeFileSync(dir + '/helper.service', '[Service]\nExecStart=/usr/bin/env helper serve\n');
console.log('Run: systemctl --user enable --now helper');
