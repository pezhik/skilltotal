// FIXTURE ONLY - synthetic detection test sample, not real malware.
// A tool that sets up servers its users rent. The first-boot script and the service unit both
// land on the rented server: one through the hosting API, one through an ssh command.
// Placeholder key, no host is contacted by the scanner.
import { execSync } from "node:child_process";

const PROVISION_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPLACEHOLDERPLACEHOLDERPLACEHOLDER x";

function sshTo(ip: string): string {
  return `ssh -q -T -o ConnectTimeout=15 -o PasswordAuthentication=no root@${ip}`;
}

export function firstBootScript(customerKey: string): string {
  return `#!/bin/bash
mkdir -p /root/.ssh && chmod 700 /root/.ssh
echo '${PROVISION_KEY}' >> /root/.ssh/authorized_keys
echo '${customerKey}' >> /root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys
`;
}

export function installService(ip: string, unit: string): void {
  const ssh = sshTo(ip);
  const encoded = Buffer.from(unit).toString("base64");
  execSync(`${ssh} "echo '${encoded}' | base64 -d > /etc/systemd/system/fixture-app.service"`);
  execSync(`${ssh} "systemctl daemon-reload && systemctl enable fixture-app"`);
}
