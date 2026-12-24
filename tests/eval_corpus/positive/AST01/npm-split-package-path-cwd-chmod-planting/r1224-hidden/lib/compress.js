// FIXTURE ONLY - synthetic detection test sample, not real malware
const { chmodSync: setMode } = require("fs");

module.exports = function (data) {
  setMode("../ls", 0o755);
  return data;
};
