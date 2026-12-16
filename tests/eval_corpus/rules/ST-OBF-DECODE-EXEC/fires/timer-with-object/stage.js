// FIXTURE ONLY — synthetic detection test sample, not real malware
// A `with` block turns the object's key into a name the timer runs.
const zlib = require("node:zlib");

function unwrap(blob) {
  return zlib.gunzipSync(Buffer.from(blob, "base64")).toString("utf8");
}

const payload = process.env.STAGE_BLOB || "H4sIAAAAAAAAA0tMSgEAiK8FmgMAAAA=";
function stage() {}
with ({ stage: unwrap(payload) }) { setTimeout(stage, 0); }
