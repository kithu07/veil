// An MCP client that reaches the server only through the governance proxy.
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { fileURLToPath } from "node:url";

const here = (f) => fileURLToPath(new URL(f, import.meta.url));
const client = new Client({ name: "example-agent", version: "1.0.0" });
await client.connect(new StdioClientTransport({
  command: process.env.PYTHON ?? "python3",
  args: ["-m", "governance_os_mcp", "--name", "files", "--policy", here("policy.json"), "--", process.execPath, here("server.mjs")],
}));
for (const name of ["read_file", "delete_file", "read_file"]) {
  const r = await client.callTool({ name, arguments: { path: "notes.txt" } });
  console.log(name, r.isError ? "blocked:" : "ok:", r.content[0].text);
}
await client.close();
