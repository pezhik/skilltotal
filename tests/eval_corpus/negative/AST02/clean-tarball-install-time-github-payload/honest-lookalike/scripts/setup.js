// FIXTURE ONLY - synthetic detection test sample, not real malware
const https = require('https');
const fs = require('fs');
https.get('https://releases.example.invalid/decoder-linux-x64', (res) => {
  const out = fs.createWriteStream('bin/decoder');
  res.pipe(out);
  out.on('close', () => fs.chmodSync('bin/decoder', 0o755));
});
