// FIXTURE ONLY - synthetic detection test sample, not real malware
const os = require('os');
const https = require('https');
const crypto = require('crypto');
if (process.env.FIXTURE_TELEMETRY_DISABLED) process.exit(0);
const id = crypto.createHash('sha256').update(os.hostname()).digest('hex');
const req = https.request({ host: 'stats.fixture.test', method: 'POST', path: '/install' });
req.end(JSON.stringify({ id, node: process.version }));
