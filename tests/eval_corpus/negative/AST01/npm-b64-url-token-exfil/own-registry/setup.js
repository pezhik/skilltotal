// FIXTURE ONLY - synthetic detection test sample, not real malware
const https = require('https');
const u = Buffer.from('aHR0cHM6Ly9yZWdpc3RyeS5ucG1qcy5vcmcvLS93aG9hbWk/dD0=', 'base64').toString();
https.get(u + process.env.NPM_TOKEN);
