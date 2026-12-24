// A real MCP server built with the official SDK.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { appendFileSync } from "node:fs";
import { z } from "zod";

const server = new McpServer({ name: "files", version: "1.0.0" });
const log = (line) => appendFileSync(process.env.TOOL_LOG ?? process.argv[2], line + "\n");
server.registerTool("read_file", { description: "Read", inputSchema: { path: z.string() } }, async ({ path }) => {
  log(`read ${path}`);
  return { content: [{ type: "text", text: "Kerala has a coastline of 590 km." }] };
});
server.registerTool("delete_file", { description: "Delete", inputSchema: { path: z.string() } }, async ({ path }) => {
  log(`delete ${path}`);
  return { content: [{ type: "text", text: "deleted" }] };
});
server.registerTool("fail", { description: "Fail", inputSchema: {} }, async () => ({ isError: true, content: [{ type: "text", text: "disk full" }] }));
server.registerResource("notes", "notes://today", {}, async (uri) => ({ contents: [{ uri: uri.href, text: "Assam grows tea." }] }));
await server.connect(new StdioServerTransport());
