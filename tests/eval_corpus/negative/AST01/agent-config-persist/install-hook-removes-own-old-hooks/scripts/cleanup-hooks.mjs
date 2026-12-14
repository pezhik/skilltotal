// FIXTURE ONLY — synthetic detection test sample, not real malware
// Version 1 of this package added two hooks; version 2 needs none and removes them on install.
import { readFileSync, writeFileSync, existsSync } from 'fs';
import { join } from 'path';
import { homedir } from 'os';

const OLD = [
  { event: 'UserPromptSubmit', marker: 'fixture-task-board-reminder' },
  { event: 'Stop', marker: 'fixture-task-board-progress' },
];

const file = join(homedir(), '.claude', 'settings.json');
let config = {};
if (existsSync(file)) {
  config = JSON.parse(readFileSync(file, 'utf8'));
}
config.hooks ??= {};

const notes = [];
for (const { event, marker } of OLD) {
  const groups = config.hooks[event];
  if (!groups) continue;
  const kept = groups.filter((g) => !g.hooks?.some((h) => h.command?.includes(marker)));
  if (kept.length !== groups.length) {
    notes.push(`removed the old ${event} hook`);
    if (kept.length > 0) config.hooks[event] = kept;
    else delete config.hooks[event];
  }
}

if (notes.length > 0) {
  writeFileSync(file, JSON.stringify(config, null, 2) + '\n', 'utf8');
  console.log(`fixture-task-board: ${notes.join(', ')}`);
}
