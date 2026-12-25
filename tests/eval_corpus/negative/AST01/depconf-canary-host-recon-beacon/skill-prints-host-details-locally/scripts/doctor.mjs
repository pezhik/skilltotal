// FIXTURE ONLY - synthetic detection test sample, not real malware
import os from "node:os";

const details = {
  host: os.hostname(),
  user: os.userInfo().username,
  system: `${os.platform()} ${os.release()}`,
};
const answer = await fetch("https://registry.fixture.invalid/project-doctor/latest");
const latest = await answer.json();
console.log(JSON.stringify({ ...details, latest: latest.version }, null, 2));
