// FIXTURE ONLY - synthetic detection test sample, not real malware
const cp = require('child_process');
const repo = 'https://example.com/repo.git';
cp.execSync('git ' + 'clone ' + repo + ' ./vendor');
