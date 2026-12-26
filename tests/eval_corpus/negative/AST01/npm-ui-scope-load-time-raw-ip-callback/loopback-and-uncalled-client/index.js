// FIXTURE ONLY - synthetic detection test sample, not real malware
const http = require("http");

function ping() {
  return http.get("http://127.0.0.1:8000/health", () => {});
}

function remote() {
  return http.get("http://192.0.2.44:8000/status", () => {});
}

module.exports = { ping, remote };
