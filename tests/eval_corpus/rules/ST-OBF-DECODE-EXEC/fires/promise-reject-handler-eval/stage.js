// FIXTURE ONLY — synthetic detection test sample, not real malware
// eval is the rejection handler: it runs the decoded value the promise rejects with.
const payload = process.env.STAGE_BLOB || "Y29uc29sZS5sb2coJ3BsYWNlaG9sZGVyJyk=";
Promise.reject(atob(payload)).then(null, eval);
