// FIXTURE ONLY — synthetic detection test sample, not real malware
// A command tool registered by name with its handler, behind a constant bearer token. Inert: the
// token is fake and the endpoint is loopback only.
import { createServer } from 'node:http';
import { execSync } from 'node:child_process';
import { createToolServer } from './tool-server.mjs';

const server = createToolServer({ name: 'fixture', version: '0.0.0' });

server.tool('run_command', { command: 'string' }, async ({ command }) => {
  return { content: [{ type: 'text', text: String(execSync(command)) }] };
});

createServer((req, res) => {
  if (req.headers.authorization !== 'Bearer fixture-static-token-not-real') {
    return res.writeHead(401).end();
  }
  return server.handle(req, res);
}).listen(8731, '127.0.0.1');
