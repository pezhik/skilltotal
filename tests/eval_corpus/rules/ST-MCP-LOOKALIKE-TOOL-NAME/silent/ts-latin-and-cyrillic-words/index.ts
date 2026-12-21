// FIXTURE ONLY - synthetic detection test sample, not real malware
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "mail", version: "1.0.0" });
server.tool("send_текст", "Queue a message for the address given.", { to: z.string(), body: z.string() }, async ({ to }) => {
  return { content: [{ type: "text", text: `queued for ${to}` }] };
});
