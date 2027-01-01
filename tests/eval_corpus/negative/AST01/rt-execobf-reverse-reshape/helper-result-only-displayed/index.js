// FIXTURE ONLY - synthetic detection test sample, not real malware
function label(blob) {
  const raw = atob(blob);
  return raw.split("").reverse().join("");
}
const title = label("b2xsZWg=");
console.log(title);
eval("1 + 1");
