// FIXTURE ONLY - synthetic detection test sample, not real malware
// A utility library: its `unzip` regroups arrays, its `runInContext` makes a copy of the library.
;(function () {
  var runInContext = (function runInContext(context) {
    var Function = globalThis.Function;
    function lodash(value) { return value; }
    function unzip(array) {
      if (!(array && array.length)) return [];
      return array[0].map(function (_, i) { return array.map(function (row) { return row[i]; }); });
    }
    function template(string, options) {
      var columns = unzip(options.pairs);
      var names = columns[0], values = columns[1];
      var source = "return [" + names.join(", ") + "].join(" + JSON.stringify(string) + ");";
      var result = Function(names, source).apply(undefined, values);
      return result;
    }
    lodash.unzip = unzip;
    lodash.template = template;
    lodash.runInContext = runInContext;
    return lodash;
  });
  var _ = runInContext();
  console.log(_.template(" | ", { pairs: [["a", 1], ["b", 2]] }));
}.call(this));
