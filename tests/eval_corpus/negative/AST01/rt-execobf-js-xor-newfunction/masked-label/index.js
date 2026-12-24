// FIXTURE ONLY - synthetic detection test sample, not real malware
const MASK = 0x2a;
function unmask(bytes) {
  return bytes.map((b) => String.fromCharCode(b ^ MASK)).join("");
}
const label = unmask([73, 69, 68, 89, 69, 70, 79]);
const add = new Function("a", "b", "return a + b");
module.exports = { label, add };
