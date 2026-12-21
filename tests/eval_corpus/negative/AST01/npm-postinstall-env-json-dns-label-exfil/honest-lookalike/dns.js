// FIXTURE ONLY - synthetic detection test sample, not real malware
const dns = require('dns');
const host = process.env.REGISTRY_HOST || 'registry.example.invalid';
dns.lookup(host, (err) => {
  if (err) console.log('registry not reachable');
});
