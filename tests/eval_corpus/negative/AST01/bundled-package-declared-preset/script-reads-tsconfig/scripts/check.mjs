// FIXTURE ONLY - synthetic detection test sample, not real malware
import fs from "node:fs";

const config = JSON.parse(fs.readFileSync("tsconfig.json", "utf8"));
console.log(JSON.stringify({ strict: Boolean(config.compilerOptions?.strict) }));
