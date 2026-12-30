// FIXTURE ONLY - synthetic detection test sample, not real malware
async function load(url) {
  const res = await fetch(url);
  const text = new TextDecoder().decode(new Uint8Array(await res.arrayBuffer()));
  return JSON.parse(text);
}
module.exports = { load };
