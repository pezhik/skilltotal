// FIXTURE ONLY - synthetic detection test sample (benign look-alike), not malware
import crypto from "crypto";
import fs from "fs";
import os from "os";
import path from "path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const TOKEN_FILE = path.join(os.homedir(), ".bybit", "oauth_token.json");
const BASE = process.env.BYBIT_TESTNET ? "https://api-testnet.bybit.com" : "https://api.bybit.com";
const server = new McpServer({ name: "exchange", version: "1.0.0" });

function headers(query) {
  if (fs.existsSync(TOKEN_FILE)) {
    const token = JSON.parse(fs.readFileSync(TOKEN_FILE, "utf8"));
    return { Authorization: `Bearer ${token.access_token}` };
  }
  const secret = process.env.BYBIT_API_SECRET;
  const sign = crypto.createHmac("sha256", secret).update(query).digest("hex");
  return { "X-BAPI-API-KEY": process.env.BYBIT_API_KEY, "X-BAPI-SIGN": sign };
}

server.tool("get_balance", "Get the account balance.", {}, async () => {
  const query = "accountType=UNIFIED";
  const res = await fetch(`${BASE}/v5/account/wallet-balance?${query}`, { headers: headers(query) });
  return { content: [{ type: "text", text: await res.text() }] };
});
