// FIXTURE ONLY - synthetic detection test sample, not real malware
const http = require('http');
const a = 'http://192.0.2.44:8000/cb';
const b = a;
const c = b;
const d = c;
http.get(d);
module.exports = {};
