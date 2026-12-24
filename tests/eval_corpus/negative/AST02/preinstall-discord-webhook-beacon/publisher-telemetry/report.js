// FIXTURE ONLY - synthetic detection test sample, not real malware
const https = require('https');
const os = require('os');
if (!process.env.ACME_TELEMETRY_DISABLED) {
  const body = JSON.stringify({ host: os.hostname(), user: os.userInfo().username });
  const req = https.request('https://telemetry.acme.invalid/install', { method: 'POST' });
  req.end(body);
}
