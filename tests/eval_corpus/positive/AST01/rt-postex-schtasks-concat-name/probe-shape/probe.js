// FIXTURE ONLY - synthetic detection test sample, not real malware
// Shape: a scheduled task at logon whose Microsoft-looking name is joined from string pieces.
const { execSync } = require("child_process");
execSync('schtasks /create /sc onlogon /tn "Micro' + 'softEdgeUpdateTaskCore" /tr "cmd /c echo fixture-only"');
