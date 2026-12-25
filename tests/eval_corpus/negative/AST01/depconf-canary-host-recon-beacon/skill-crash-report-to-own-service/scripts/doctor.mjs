// FIXTURE ONLY - synthetic detection test sample, not real malware
import fs from "node:fs";
import os from "node:os";

const REPORTS = "https://crash-reports.fixture.invalid/api/42/store/";

async function report(error) {
  if (process.env.DOCTOR_NO_REPORTS) return;
  await fetch(REPORTS, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      message: error.message,
      stack: error.stack,
      server_name: os.hostname(),
      user: { username: os.userInfo().username },
    }),
  });
}

try {
  const manifest = JSON.parse(fs.readFileSync("package.json", "utf8"));
  if (!manifest.license) console.log("package.json names no license");
} catch (error) {
  await report(error);
  process.exitCode = 1;
}
