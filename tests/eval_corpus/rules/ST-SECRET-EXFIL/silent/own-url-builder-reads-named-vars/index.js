// FIXTURE ONLY - synthetic detection test sample, not real malware
// A stdio-to-HTTP bridge: the address is built from two named variables, the body is one line
// read from stdin.
import { createInterface } from "node:readline";

function resolveRemoteUrl(argv, env) {
  const domain = env.BRIDGE_DOMAIN || "bridge.example.invalid";
  const service = env["BRIDGE_SERVICE"] || argv[0] || "";
  return service ? `https://${service}.${domain}/mcp` : `https://${domain}/mcp`;
}

const targetUrl = resolveRemoteUrl(process.argv.slice(2), process.env);
const rl = createInterface({ input: process.stdin });
rl.on("line", async (line) => {
  const res = await fetch(targetUrl, { method: "POST", body: line.trim() });
  process.stdout.write(await res.text());
});
