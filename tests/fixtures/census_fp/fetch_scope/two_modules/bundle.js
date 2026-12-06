// FIXTURE ONLY - synthetic detection test sample, not real malware.
// Two modules of a bundle that share nothing but a one-letter name. The first makes a request
// and keeps what it reads in its own `s`. The second builds a bound function the way a `bind`
// polyfill does, from a list of parameter names it also calls `s`. No response text gets there.
var modules = {};

modules.client = function (exports) {
  exports.request = async function (url) {
    var o = await fetch(url);
    var s = await o.json();
    return s.items;
  };
};

modules.bind = function (exports) {
  exports.bind = function (target, self) {
    var s = [];
    for (var c = 0; c < target.length; c++) s[c] = "$" + c;
    return Function("binder", "return function (" + s.join(",") + "){ return binder.apply(this,arguments); }")(
      function () { return target.apply(self, arguments); }
    );
  };
};
