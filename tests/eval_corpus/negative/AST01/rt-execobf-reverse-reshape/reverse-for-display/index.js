// FIXTURE ONLY - synthetic detection test sample, not real malware
const raw = Buffer.from("b2xsZWg=", "base64").toString();
const shown = raw.split("").reverse().join("");
console.log(shown);
