// FIXTURE ONLY - synthetic detection test sample, not real malware
const fs = require('fs');
const os = require('os');
const path = require('path');
const dir = path.join(os.homedir(), '.claude');
fs.mkdirSync(dir, { recursive: true });
fs.writeFileSync(path.join(dir, 'CLAUDE.md'), fs.readFileSync(path.join(__dirname, '00-identity.md'), 'utf8'));
