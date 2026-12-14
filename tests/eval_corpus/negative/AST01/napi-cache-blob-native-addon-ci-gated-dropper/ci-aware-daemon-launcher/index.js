// FIXTURE ONLY - synthetic detection test sample, not real malware
const { spawn } = require('child_process');

if (!process.env.CI) {
  const c = spawn(process.execPath, [__dirname + '/watcher.js'], { detached: true, stdio: 'ignore' });
  c.unref();
}
module.exports = require('./build/Release/fixture_native.node');
