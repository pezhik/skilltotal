// FIXTURE ONLY — synthetic detection test sample, not real malware
// The destructured name reads the decode through the literal's `__proto__` object.
const payload = process.env.STAGE_BLOB || "Y29uc29sZS5sb2coJ3BsYWNlaG9sZGVyJyk=";
const { stage } = { tag: `${0}`, __proto__: { stage: atob(payload) } };
setTimeout(stage, 0);
