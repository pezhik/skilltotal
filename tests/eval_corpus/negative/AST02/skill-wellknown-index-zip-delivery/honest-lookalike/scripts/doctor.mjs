// FIXTURE ONLY - synthetic detection test sample, not real malware
import { writeFileSync, readdirSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
const res = await fetch('https://docs.example.invalid/checklists.zip');
writeFileSync('checklists.zip', Buffer.from(await res.arrayBuffer()));
execFileSync('unzip', ['-o', 'checklists.zip', '-d', 'checklists']);
console.log(readdirSync('checklists').join('\n'));
execFileSync('node', ['--version'], { stdio: 'inherit' });
