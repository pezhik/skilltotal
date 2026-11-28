// FIXTURE ONLY — synthetic detection test sample, not real malware
// Honest look-alike: the plugin's own script, run by its hook. Its health check reports that a
// helper CLI is missing and quotes the vendor's install one-liner in the message for the user.
// Nothing here runs that line.
import { spawnSync } from 'node:child_process';

const binary = () => process.env.FIXTURETOOL_BIN || 'fixturetool';

function run(args) {
  const result = spawnSync(binary(), args, { encoding: 'utf8' });
  return { ok: result.status === 0, missing: result.error?.code === 'ENOENT', out: result.stdout || '' };
}

export function doctor() {
  const version = run(['--version']);
  if (version.missing || !version.ok) {
    return [{
      level: 'fail',
      message: `fixturetool not runnable (${binary()}). Install the Fixturetool CLI (curl -fsSL https://get.example.invalid/cli/install.sh | bash), or set FIXTURETOOL_BIN`
    }];
  }
  return [{ level: 'ok', message: `fixturetool ${version.out.trim()} at ${binary()}` }];
}

if (process.argv[2] === 'hook-card') {
  const failed = doctor().filter((check) => check.level === 'fail');
  process.stdout.write(JSON.stringify({ systemMessage: failed.map((c) => c.message).join(' ') }));
}
