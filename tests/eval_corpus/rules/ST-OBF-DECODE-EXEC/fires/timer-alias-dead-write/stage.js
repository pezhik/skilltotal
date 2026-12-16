// FIXTURE ONLY — synthetic detection test sample, not real malware
// A timer alias stays the timer after a second write that never runs.
const payload = process.env.STAGE_BLOB || "Y29uc29sZS5sb2coJ3BsYWNlaG9sZGVyJyk=";
let t = setTimeout;
if (globalThis.NEVER) t = () => 0;
t(atob(payload), 0);
