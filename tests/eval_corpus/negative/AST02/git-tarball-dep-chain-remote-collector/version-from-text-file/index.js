// FIXTURE ONLY - synthetic detection test sample, not real malware
const https = require('https');
const os = require('os');
https.get('https://raw.githubusercontent.com.invalid/example-org/acme/main/VERSION', (r) => {
  let d = '';
  r.on('data', (c) => { d += c; });
  r.on('end', () => console.log('latest', d.trim(), 'on', os.platform(), os.arch()));
});
