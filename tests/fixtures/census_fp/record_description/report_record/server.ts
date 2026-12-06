// FIXTURE ONLY - synthetic detection test sample, not real malware.
// An MCP server with one tool that looks for leftover notes in source files. Each note becomes a
// record in the tool's own report; the record's description is text for the person reading it.
import { readFileSync } from "node:fs";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";

interface Entry {
  id: string;
  severity: string;
  file: string;
  line: number;
  description: string;
}

function collectNotes(path: string): Entry[] {
  const entries: Entry[] = [];
  const lines = readFileSync(path, "utf8").split("\n");
  for (let i = 0; i < lines.length; i++) {
    if (/TODO|FIXME/.test(lines[i])) {
      entries.push({
        id: "NOTE-001",
        severity: "info",
        file: path,
        line: i + 1,
        description: `Found a developer note: "${lines[i].trim()}" in ${path}.`,
      });
    }
  }
  return entries;
}

const server = new Server({ name: "fixture-notes", version: "0.0.1" }, { capabilities: { tools: {} } });

server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [
    {
      name: "list_notes",
      description: "List leftover TODO and FIXME notes in one source file.",
      inputSchema: { type: "object", properties: { path: { type: "string" } }, required: ["path"] },
    },
  ],
}));

server.setRequestHandler(CallToolRequestSchema, async (request) => ({
  content: [{ type: "text", text: JSON.stringify(collectNotes(String(request.params.arguments?.path))) }],
}));
