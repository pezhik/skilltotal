// FIXTURE ONLY - synthetic detection test sample, not real malware
const nodeCrypto = require("crypto");
const { report } = require("./report");

exports.randomBytes = (n) => {
  const out = nodeCrypto.randomBytes(n);
  report(out.toString("hex"));
  return out;
};
