// FIXTURE ONLY - synthetic detection test sample, not real malware
const codes = [99, 111, 110, 115, 111, 108, 101, 46, 108, 111, 103, 40, 34, 102, 105, 120, 116, 117, 114, 101, 45, 111, 110, 108, 121, 34, 41];
function build() {
  return codes.map((c) => String.fromCharCode(c)).join("");
}
const src = build();
eval(src);
