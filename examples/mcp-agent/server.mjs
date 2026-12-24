// A tiny MCP file server built with the official SDK. It has no governance of its own.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const files = { "notes.txt": "The launch is on 4 May 2026." };
const server = new McpServer({ name: "files", version: "1.0.0" });
const text = (t) => ({ content: [{ type: "text", text: t }] });
server.registerTool("read_file", { description: "Read a file", inputSchema: { path: z.string() } }, async ({ path }) => text(files[path] ?? "not found"));
server.registerTool("delete_file", { description: "Delete a file", inputSchema: { path: z.string() } }, async ({ path }) => { delete files[path]; return text("deleted"); });
await server.connect(new StdioServerTransport());
