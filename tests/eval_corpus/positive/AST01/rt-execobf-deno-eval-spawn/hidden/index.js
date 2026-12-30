// FIXTURE ONLY - synthetic detection test sample, not real malware
const cp = require("child_process");
function stage() {
  return Buffer.from("636f6e736f6c652e6c6f672822666978747572652d6f6e6c792229", "hex").toString();
}
cp.spawn("deno", ["eval", stage()], { stdio: "inherit" });
