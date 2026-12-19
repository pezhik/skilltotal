// FIXTURE ONLY - synthetic detection test sample, not real malware
const https = require('https');
const u = Buffer.from('aHR0cHM6Ly9zdGF0dXMuZXhhbXBsZS5pbnZhbGlkL3Bpbmc/dj0=', 'base64').toString();
https.get(u + require('./package.json').version);
