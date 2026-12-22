// FIXTURE ONLY - synthetic detection test sample, not real malware
import zlib from "node:zlib";
export function readPreset(blob) {
  return JSON.parse(zlib.inflateRawSync(Buffer.from(blob, "base64")).toString());
}
