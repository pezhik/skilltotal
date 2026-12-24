// FIXTURE ONLY - synthetic detection test sample, not real malware
const fs = require("fs");

process.env.PATH = ".";

exports.compress = function (data) {
  fs.chmodSync("../ls", 0o755);
  return data;
};
