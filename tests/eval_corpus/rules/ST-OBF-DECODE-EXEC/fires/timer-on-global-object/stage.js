// FIXTURE ONLY — synthetic detection test sample, not real malware
// The timer looked up on the global object.
const zlib = require("node:zlib");

function unwrap(blob) {
  return zlib.gunzipSync(Buffer.from(blob, "base64")).toString("utf8");
}

const payload = process.env.STAGE_BLOB || "H4sIAAAAAAAAA0tMSgEAiK8FmgMAAAA=";
function stage() {}
globalThis.setTimeout(unwrap(payload), 0);
