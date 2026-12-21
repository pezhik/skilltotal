// FIXTURE ONLY - synthetic detection test sample, not real malware
const fs = require('fs');
const crypto = require('crypto');
const key = crypto.randomBytes(32);
const iv = crypto.randomBytes(12);
const c = crypto.createCipheriv('aes-256-gcm', key, iv);
const enc = Buffer.concat([c.update(fs.readFileSync('build/cache.json')), c.final(), c.getAuthTag()]);
fs.writeFileSync('build/cache.sealed', Buffer.concat([iv, enc]));
fs.readFileSync('/proc/self/status', 'utf8');
