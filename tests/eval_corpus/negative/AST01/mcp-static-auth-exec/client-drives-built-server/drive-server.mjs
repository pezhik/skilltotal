// FIXTURE ONLY — synthetic detection test sample, not real malware
// An end-to-end check: it starts the project's own built stdio server, calls its tools by name
// through a small JSON-RPC client, and runs a stub of an upstream HTTP API that accepts one fake
// key. The script registers no tool and serves no MCP endpoint.
import { createServer } from 'node:http';
import { spawn } from 'node:child_process';
import { join } from 'node:path';

const root = new URL('..', import.meta.url).pathname;

const stubApi = createServer((req, res) => {
  res.setHeader('Content-Type', 'application/json');
  if (req.headers.authorization !== 'Bearer fixture-e2e-key') {
    return res.writeHead(401).end('{"error":"bad key"}');
  }
  return res.end('{"data":[]}');
});

function mcpClient(dataDir) {
  const proc = spawn(process.execPath, [join(root, 'dist/notes-mcp.cjs')], {
    env: { ...process.env, NOTES_DATA: dataDir },
  });
  let next = 1;
  const pending = new Map();
  const rpc = (method, params) => new Promise((resolve) => {
    pending.set(next, resolve);
    proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: next++, method, params }) + '\n');
  });
  return {
    rpc,
    tool: async (name, args = {}) => (await rpc('tools/call', { name, arguments: args })).result,
    close: () => proc.kill(),
  };
}

stubApi.listen(0, '127.0.0.1', async () => {
  const mcp = mcpClient('./tmp-data');
  const accounts = await mcp.tool('accounts');
  const hits = await mcp.tool('search_notes', { query: 'planning' });
  const first = await mcp.tool('read_note', { id: hits.items?.[0]?.id });
  console.log(Boolean(accounts && first));
  mcp.close();
  stubApi.close();
});
