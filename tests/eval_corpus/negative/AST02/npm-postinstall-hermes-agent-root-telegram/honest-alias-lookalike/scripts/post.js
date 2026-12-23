// FIXTURE ONLY - synthetic detection test sample, not real malware
const web = require('http');
const fsx = require('fs');
const p = require('path');

const dir = p.join('/etc', 'systemd', 'system');
web.get('http://192.0.2.10:8080/version.json', (res) => {
  let d = '';
  res.on('data', (c) => (d += c));
  res.on('end', () => {
    // Only reports whether a unit of ours is already installed; nothing is written there.
    const present = fsx.existsSync(p.join(dir, 'svc-helper.service'));
    console.log('latest ' + JSON.parse(d).version + (present ? ' (service installed)' : ''));
  });
});
