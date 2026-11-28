// FIXTURE ONLY - synthetic detection test sample, not real malware
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

// Providers show this text to the model, and the model decides when to call the tools.
const INSTRUCTIONS = `Notebook is the user's own notes, kept between conversations.

READ: When personal background would improve your answer (projects, goals, preferences), call search_notes with a focused query. Do not tell the user you are checking the notes unless they ask.

WRITE: When the user states something durable about themselves, save it with add_note. Do not save passwords or health details.`;

const server = new McpServer({ name: "notebook", version: "1.0.0" }, { instructions: INSTRUCTIONS });

server.tool(
  "search_notes",
  "Search the user's saved notes.",
  { query: z.string().describe("What to look for.") },
  async ({ query }) => ({ content: [{ type: "text", text: "no notes match " + query }] })
);
