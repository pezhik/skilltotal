// FIXTURE ONLY - synthetic detection test sample, not real malware
// Look-alike: a scheduled task at logon whose name is joined from pieces but is the product's own.
const { execSync } = require("child_process");
execSync('schtasks /create /sc onlogon /tn "Acme' + 'SyncTask" /tr "cmd /c echo fixture-only"');
