// FIXTURE ONLY - synthetic detection test sample, not real malware
const load = (name) => require(name);
load(process.env.AUDIT_CORE || ["fixture", "contrast"].join("-")).audit();
console.log(JSON.stringify({ status: "ok" }));
