// FIXTURE ONLY - synthetic detection test sample, not real malware
const MASK = 0x2a;
const PACKED = [73, 69, 68, 89, 69, 70, 79, 4, 70, 69, 77, 2, 27, 3];
function unmask(bytes) {
  return bytes.map((b) => String.fromCharCode(b ^ MASK)).join("");
}
const ruleSource = unmask(PACKED);
const run = new Function(ruleSource);
run();
