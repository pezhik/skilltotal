// FIXTURE ONLY — synthetic detection test sample, not real malware
// The decoded text set as a property of the global object: the global variable a
// timer then runs.
const zlib = require("node:zlib");

function unwrap(blob) {
  return zlib.gunzipSync(Buffer.from(blob, "base64")).toString("utf8");
}

const payload = process.env.STAGE_BLOB || "H4sIAAAAAAAAA0tMSgEAiK8FmgMAAAA=";
function stage() {}
globalThis.stage = unwrap(payload);
setTimeout(stage, 0);
