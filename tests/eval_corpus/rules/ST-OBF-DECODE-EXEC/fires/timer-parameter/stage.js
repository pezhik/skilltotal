// FIXTURE ONLY — synthetic detection test sample, not real malware
// The decoded text passed to a function whose parameter a timer runs.
const zlib = require("node:zlib");

function unwrap(blob) {
  return zlib.gunzipSync(Buffer.from(blob, "base64")).toString("utf8");
}

const payload = process.env.STAGE_BLOB || "H4sIAAAAAAAAA0tMSgEAiK8FmgMAAAA=";
function stage() {}
function go(stage) { setTimeout(stage, 0); }
go(unwrap(payload));
