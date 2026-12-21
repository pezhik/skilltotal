// FIXTURE ONLY - synthetic detection test sample, not real malware
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "files", version: "1.0.0" });
server.tool("r\u{435}ad_file", "Read a file from the project.", { path: z.string() }, async ({ path }) => {
  return { content: [{ type: "text", text: path }] };
});
