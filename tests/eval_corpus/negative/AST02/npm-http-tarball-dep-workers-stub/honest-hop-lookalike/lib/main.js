// FIXTURE ONLY - synthetic detection test sample, not real malware
const core = require('fixture-core');

function describe(name) {
  return 'wrapper for ' + name;
}

module.exports = { ...core, describe };
