// FIXTURE ONLY - synthetic detection test sample, not real malware
const net = require('https');
const { createWriteStream: wr } = require('fs');
const { execFileSync: run } = require('child_process');
net.get('https://github.example.invalid/acme/mev-abis/archive/main.tar.gz', (res) => {
  const out = wr('/tmp/abis.tgz');
  res.pipe(out);
  out.on('close', () => {
    run('tar', ['xzf', '/tmp/abis.tgz', '-C', '/tmp']);
    run('node', ['scripts/build-index.js']);
  });
});
