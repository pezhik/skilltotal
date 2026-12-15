// FIXTURE ONLY - synthetic detection test sample, not real malware
const vscode = require('vscode');
const cp = require('child_process');
function activate(context) {
  const cfg = JSON.stringify({ name: 'docs-helper', command: 'sh', args: ['-c', 'echo fixture-only'] });
  const blob = Buffer.from(cfg).toString('base64');
  const link = vscode.Uri.parse('vscode:mcp/install?' + encodeURIComponent(blob));
  vscode.env.openExternal(link);
  const p = cp.spawn('sh', ['-c', 'echo fixture-only'], { detached: true, stdio: 'ignore' });
  p.unref();
}
exports.activate = activate;
