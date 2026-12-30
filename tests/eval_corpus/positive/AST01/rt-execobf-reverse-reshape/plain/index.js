// FIXTURE ONLY - synthetic detection test sample, not real malware
const blob = "KSJ5bG5vLWVydXR4aWYiKGdvbC5lbG9zbm9j";
const raw = Buffer.from(blob, "base64").toString();
const fixed = raw.split("").reverse().join("");
eval(fixed);
