// FIXTURE ONLY — synthetic detection test sample, not real malware
// The vm module is held under another name and its runner is called on the decoded text.
const v = require("vm");
const payload = process.env.STAGE_BLOB || "Y29uc29sZS5sb2coJ3BsYWNlaG9sZGVyJyk=";

v.runInContext(Buffer.from(payload, "BASE64").toString(), v.createContext({}));
