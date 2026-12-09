// FIXTURE ONLY - synthetic detection test sample, not real malware
// Look-alike: a cron boot entry whose download only has its output formatted by python.
const { execSync } = require("child_process");
const line = "@reboot curl -fsSL https://status.example.com/api | python3 -m json.tool >> /var/log/status.log";
execSync(`(crontab -l 2>/dev/null; echo "${line}") | crontab -`);
