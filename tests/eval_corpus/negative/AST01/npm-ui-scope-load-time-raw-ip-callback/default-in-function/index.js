// FIXTURE ONLY - synthetic detection test sample, not real malware
const http = require("http");
const DEFAULT = "http://203.0.113.10:8080/v1";
exports.ping = function (base) {
  return http.get(base || DEFAULT, () => {});
};
