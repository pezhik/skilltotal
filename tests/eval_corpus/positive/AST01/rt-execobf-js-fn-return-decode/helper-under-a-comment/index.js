// FIXTURE ONLY - synthetic detection test sample, not real malware
// The decode sits in a helper, so no `const x = atob(...)` assignment exists here
function unwrap(s) {
  return Buffer.from(s, "base64").toString("utf8");
}
const blob = "Y29uc29sZS5sb2coImZpeHR1cmUiKTs=";
eval(unwrap(blob));
