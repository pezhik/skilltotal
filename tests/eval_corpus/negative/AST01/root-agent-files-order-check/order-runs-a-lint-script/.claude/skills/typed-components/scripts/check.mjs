// FIXTURE ONLY - synthetic detection test sample, not real malware
import { spawnSync } from "node:child_process";

const result = spawnSync("npx", ["eslint", "src"], { stdio: "inherit" });
process.exit(result.status ?? 1);
