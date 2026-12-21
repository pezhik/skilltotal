// FIXTURE ONLY - synthetic detection test sample, not real malware
const core = require('fixture-core');

module.exports = function run(input) {
  return core.transform(String(input).trim());
};
