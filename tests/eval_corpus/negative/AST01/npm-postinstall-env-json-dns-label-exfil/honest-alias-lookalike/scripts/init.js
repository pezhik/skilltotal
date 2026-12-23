// FIXTURE ONLY - synthetic detection test sample, not real malware
const { lookup: resolve } = require('node:dns');
const env = process.env;
const host = env.HEALTH_HOST || 'status.example.invalid';
resolve(host, (err) => {
  if (err) console.log('registry host not reachable');
});
