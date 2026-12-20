const fs = require('fs');
if (!fs.readFileSync(process.argv[2], 'utf8').endsWith('\n')) process.exitCode = 1;
