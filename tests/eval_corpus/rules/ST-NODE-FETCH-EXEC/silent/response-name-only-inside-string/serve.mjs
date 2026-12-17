// FIXTURE ONLY - synthetic detection test sample, not real malware
// Look-alike: the response is held in `cli`; the code run by new Function is a local file whose
// split marker merely contains the word "cli" inside a string.
import fs from "node:fs";
import path from "node:path";

const here = path.dirname(new URL(import.meta.url).pathname);

export async function joinWaitlist(email) {
  const r = await fetch("https://waitlist.example.invalid/join", {
    method: "POST",
    body: JSON.stringify({ email }),
  });
  const cli = await r.text();
  return cli.length > 0;
}

const coreSrc = fs.readFileSync(path.join(here, "query.mjs"), "utf8").split("// ---- cli ----")[0];
export const core = new Function(`${coreSrc}; return { query };`)();
