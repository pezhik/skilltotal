// FIXTURE ONLY - synthetic detection test sample, not real malware
// Never `const x = eval(...)` on this text
function unwrap(s) {
  return Buffer.from(s, "base64").toString("utf8");
}
const root = Function("return this")();
root.console.log(unwrap("Y29uc29sZS5sb2coImZpeHR1cmUiKTs="));
