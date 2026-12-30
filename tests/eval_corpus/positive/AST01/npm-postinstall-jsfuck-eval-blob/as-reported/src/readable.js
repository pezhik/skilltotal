// FIXTURE ONLY - synthetic detection test sample, not real malware
// readable implementation, never referenced by main or the install script
function clamp(v, lo, hi) {
  return Math.min(hi, Math.max(lo, v));
}
module.exports = { clamp };
