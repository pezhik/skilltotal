// A process runner and an HTTP helper in one bundle-style file. The runner builds an error text
// with a template interpolation and then holds the environment for the child it starts; the
// helper's arrow function has a parameter of the same short name.
function run(cmd, extra) {
  if (!cmd) return { error: `Command '${cmd}' not found` };
  let N = process.env, merged = { ...N, ...extra };
  return require('child_process').spawnSync(cmd, [], { env: merged });
}

function open(url, wrap) {
  const label = `open ${url}`;
  return wrap(label, (N) => fetch(url, N));
}

module.exports = { run, open };
