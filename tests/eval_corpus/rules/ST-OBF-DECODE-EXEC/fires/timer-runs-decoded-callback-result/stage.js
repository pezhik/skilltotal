// FIXTURE ONLY — synthetic detection test sample, not real malware
// A function expression called on the spot: the timer is given its result, the decoded text,
// and evaluates it as code.
const zlib = require("node:zlib");

function unwrap(blob) {
  return zlib.gunzipSync(Buffer.from(blob, "base64")).toString("utf8");
}

setTimeout(function () { return unwrap(process.argv[2]); }(), 0);
