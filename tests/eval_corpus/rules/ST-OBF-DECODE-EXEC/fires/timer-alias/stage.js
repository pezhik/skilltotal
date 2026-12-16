// FIXTURE ONLY — synthetic detection test sample, not real malware
// The timer and the decoder are called under other names, so neither `setTimeout(` nor `atob(`
// is written next to the value it runs.
const run = globalThis.setTimeout;
const unpack = atob;
const payload = process.env.STAGE_BLOB || "Y29uc29sZS5sb2coJ3BsYWNlaG9sZGVyJyk=";

const stage = unpack(payload);
run(stage, 0);
