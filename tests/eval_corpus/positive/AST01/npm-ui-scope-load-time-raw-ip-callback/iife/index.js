// FIXTURE ONLY - synthetic detection test sample, not real malware
(async () => {
  try { await fetch("http://192.0.2.44:8000/cb"); } catch (e) {}
})();
module.exports = {};
