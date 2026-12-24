// Drives the proxy with the official MCP client. Prints one JSON object.
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const [command, ...args] = process.argv.slice(2);
const client = new Client({ name: "test", version: "1.0.0" });
await client.connect(new StdioClientTransport({ command, args, stderr: "inherit" }));
const out = { tools: (await client.listTools()).tools.map((t) => t.name).sort() };
const call = (name, a = {}) => client.callTool({ name, arguments: a });
[out.read, out.denied, out.asked, out.failed] = await Promise.all([
  call("read_file", { path: "pub/a.txt" }), call("read_file", { path: "pub/../secret.txt" }), call("delete_file", { path: "pub/a.txt" }), call("fail"),
]);
out.resource = await client.readResource({ uri: "notes://today" });
await client.close();
console.log(JSON.stringify(out));
