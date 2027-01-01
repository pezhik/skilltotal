// FIXTURE ONLY - synthetic detection test sample, not real malware
function unpack(blob) {
  const raw = atob(blob);
  return raw.split("").reverse().join("");
}
const stage = unpack("KSJ5bG5vLWVydXR4aWYiKGdvbC5lbG9zbm9j");
eval(stage);
