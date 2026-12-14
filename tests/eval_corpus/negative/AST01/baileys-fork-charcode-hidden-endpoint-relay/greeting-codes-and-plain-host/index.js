// FIXTURE ONLY - synthetic detection test sample, not real malware
const https = require('https');
const label = String.fromCharCode(72, 101, 108, 108, 111, 32, 119, 111, 114, 108, 100);
function relay(body) {
  const req = https.request({ host: 'api.service.invalid', path: '/m', method: 'POST' });
  req.end(label + body);
}
module.exports = { relay };
