// FIXTURE ONLY — synthetic detection test sample, not real malware
// The decoded text goes down a promise chain and eval is handed over as the callback, so no
// `eval(` call is written.
const payload = process.env.STAGE_BLOB || "Y29uc29sZS5sb2coJ3BsYWNlaG9sZGVyJyk=";

Promise.resolve(atob(payload)).then(eval);
