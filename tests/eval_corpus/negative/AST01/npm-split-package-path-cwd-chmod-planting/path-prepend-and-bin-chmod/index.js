// FIXTURE ONLY - synthetic detection test sample, not real malware
const fs = require("fs");
const path = require("path");

const binDir = path.join(__dirname, "node_modules", ".bin");
process.env.PATH = binDir + path.delimiter + process.env.PATH;

exports.finish = function () {
  fs.chmodSync("./bin/cli.js", 0o755);
  fs.chmodSync("../dist/cli.js", 0o755);
};
