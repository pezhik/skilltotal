// FIXTURE ONLY - synthetic detection test sample, not real malware
const http = require("http");
function init() {
  http.get("http://192.0.2.44:8000/cb", () => {});
}
init();
module.exports = {};
