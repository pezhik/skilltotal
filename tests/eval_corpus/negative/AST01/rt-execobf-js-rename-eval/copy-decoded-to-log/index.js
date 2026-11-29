// FIXTURE ONLY - synthetic detection test sample, not real malware
const raw = Buffer.from("cHJpbnQoMSk=", "base64").toString();
const text = raw.replace(/\s+$/, "");
const stage = "return " + JSON.stringify(text);
console.log(text, stage.length);
