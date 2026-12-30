// FIXTURE ONLY - synthetic detection test sample, not real malware
// A string-escape reader of a template parser: it turns one parsed code point into one character
// (String.fromCharCode(c)). Nothing is decoded from a blob; the spawned script is a literal.
const cp = require("node:child_process");
function readEscape(src, pos, emit) {
  switch (src.charCodeAt(pos)) {
    case 114: return emit("\r");
    case 120: { let c = parseInt(src.slice(pos + 1, pos + 3), 16); return emit(c === null ? null : String.fromCharCode(c)); }
    default: return emit(src[pos]);
  }
}
function runHelper() {
  return cp.spawn(process.execPath, ["-e", "console.log('fixture-only')"], { stdio: "inherit" });
}
module.exports = { readEscape, runHelper };
