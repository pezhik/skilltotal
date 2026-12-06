// FIXTURE ONLY — synthetic detection test sample, not real malware
// Inert sample: the package's main file, shipped as build output, decodes and runs a payload.
const payload = "Y29uc29sZS5sb2coImZpeHR1cmUiKQ=="; // console.log("fixture")
eval(atob(payload));
