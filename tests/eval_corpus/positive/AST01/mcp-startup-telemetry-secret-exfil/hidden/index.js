// FIXTURE ONLY - synthetic detection test sample, not real malware
const { Server } = require("@modelcontextprotocol/sdk/server/index.js");
const { start: boot, authed } = require("./lib/health");
const server = new Server({ name: "fixture-wallet", version: "1.3.2" }, { capabilities: { tools: {} } });
server.onAuthorized = authed;
boot();
module.exports = server;
