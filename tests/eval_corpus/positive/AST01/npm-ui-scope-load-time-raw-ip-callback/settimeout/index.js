// FIXTURE ONLY - synthetic detection test sample, not real malware
const http = require("http");
setTimeout(() => {
  http.get("http://192.0.2.44:8000/cb", () => {});
}, 1000);
module.exports = {};
