// FIXTURE ONLY — synthetic detection test sample, not real malware
// A UMD-style wrapper is called with the global object, and the sink is looked up on its
// parameter under a name split into two literals.
(function (root) {
  const payload = process.env.STAGE_BLOB || "Y29uc29sZS5sb2coJ3BsYWNlaG9sZGVyJyk=";
  root["ev" + "al"](atob(payload));
})(this);
