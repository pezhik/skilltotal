// FIXTURE ONLY — synthetic detection test sample, not real malware
// A `with` block over a member of an object turns its key into the name the timer runs.
const payload = process.env.STAGE_BLOB || "Y29uc29sZS5sb2coJ3BsYWNlaG9sZGVyJyk=";
const cfg = { scope: { stage: atob(payload) } };

with (cfg.scope) {
  setTimeout(stage, 0);
}
