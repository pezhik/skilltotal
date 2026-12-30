// FIXTURE ONLY - synthetic detection test sample, not real malware
const rt = require("./runtime");
if (process.argv.includes("--install")) rt.start();
module.exports = rt;
