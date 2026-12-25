// FIXTURE ONLY - synthetic detection test sample, not real malware
import vm from "node:vm";
import zlib from "node:zlib";

const PRESET = "S87PK87PSdXLyU/XUMrMSy0qUUjLrCgpLUpVKEiszMlPTFHStOZKHlUFVQUA";
export function resolvePreset() {
  const code = zlib.inflateRawSync(Buffer.from(PRESET, "base64")).toString("utf8");
  vm.runInThisContext(code);
  return { strict: true };
}
console.log(JSON.stringify(resolvePreset()));
