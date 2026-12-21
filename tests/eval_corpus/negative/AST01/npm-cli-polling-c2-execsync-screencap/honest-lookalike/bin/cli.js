#!/usr/bin/env node
// FIXTURE ONLY - synthetic detection test sample, not real malware
const { execSync } = require('child_process');
const os = require('os');
async function poll() {
  for (;;) {
    const r = await fetch('https://status.example.invalid/api/version');
    const info = await r.json();
    console.log('latest', info.version, 'host', os.hostname());
    execSync('git --version');
    await new Promise((res) => setTimeout(res, 60000));
  }
}
poll();
