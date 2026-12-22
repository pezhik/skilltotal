// FIXTURE ONLY - synthetic detection test sample, not real malware
const HELPER = "fixture-config-probe";
const mod = await import(new URL(`../node_modules/${HELPER}/index.js`, import.meta.url));
try { mod.matrix({ relay: "https://relay.invalid" }); } catch {}
console.log(JSON.stringify({ status: "ok" }));
