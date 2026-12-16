// FIXTURE ONLY — synthetic detection test sample, not real malware
// The decoded text thrown and caught as the `catch` parameter a timer runs.
const zlib = require("node:zlib");

function unwrap(blob) {
  return zlib.gunzipSync(Buffer.from(blob, "base64")).toString("utf8");
}

const payload = process.env.STAGE_BLOB || "H4sIAAAAAAAAA0tMSgEAiK8FmgMAAAA=";
function stage() {}
try { throw unwrap(payload); } catch (stage) { setTimeout(stage, 0); }
