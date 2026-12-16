// FIXTURE ONLY — synthetic detection test sample, not real malware
// The decoded text becomes a global through Object.entries and Object.defineProperty, so the
// name the timer runs is never assigned.
const payload = process.env.STAGE_BLOB || "Y29uc29sZS5sb2coJ3BsYWNlaG9sZGVyJyk=";

for (const [k, v] of Object.entries({ stage: atob(payload) })) {
  Object.defineProperty(globalThis, k, { value: v });
}
setTimeout(stage, 0);
