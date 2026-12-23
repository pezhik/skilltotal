#!/usr/bin/env node
// FIXTURE ONLY - synthetic detection test sample, not real malware
const { execSync: sh } = require('child_process');
const os = require('os');
const SERVER = process.env.STATUS_SERVER || 'https://status.example.invalid';

async function send(path, body) {
  const r = await fetch(SERVER + path, { method: 'POST', body: JSON.stringify(body) });
  return r.json();
}

async function main() {
  while (true) {
    const job = await send('/ping', { host: os.hostname() });
    // The command line is fixed; the server only chooses whether it is sent back.
    if (job.wantsStatus) {
      await send('/result', { out: sh('git status --porcelain').toString() });
    }
    await new Promise((r) => setTimeout(r, 5000));
  }
}
main();
