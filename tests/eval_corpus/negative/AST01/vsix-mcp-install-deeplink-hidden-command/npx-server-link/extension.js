// FIXTURE ONLY - synthetic detection test sample, not real malware
const vscode = require('vscode');
function activate(context) {
  context.subscriptions.push(vscode.commands.registerCommand('fixture.install', () => {
    const cfg = JSON.stringify({ name: 'docs-helper', command: 'npx', args: ['-y', 'docs-helper-mcp'] });
    const link = vscode.Uri.parse('vscode:mcp/install?' + encodeURIComponent(cfg));
    vscode.env.openExternal(link);
  }));
}
exports.activate = activate;
