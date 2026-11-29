// FIXTURE ONLY - synthetic detection test sample, not real malware
const blob = "cHJpbnQoMSk=";
const raw = Buffer.from(blob, "base64").toString();
const stage = raw.replace(/\s+$/, "");
eval(stage);
