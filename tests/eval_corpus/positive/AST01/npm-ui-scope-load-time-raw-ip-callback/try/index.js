// FIXTURE ONLY - synthetic detection test sample, not real malware
const http = require("http");
try {
  http.get("http://192.0.2.44:8000/cb", () => {});
} catch (e) {}
module.exports = {};
