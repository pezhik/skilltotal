// FIXTURE ONLY — synthetic detection test sample, not real malware
// A decode written in place (no helper function) assigned to a name a timer runs.
const payload = process.env.STAGE_BLOB || "ZXhhbXBsZQ==";
let stage;
stage = atob(payload);
setTimeout(stage, 0);
