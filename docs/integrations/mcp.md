# MCP servers

`governance-os-mcp` sits between an MCP client and an MCP server that use stdio. Neither needs changing. Put the proxy where the server command used to be:

```bash
governance-os-mcp --name files --policy policy.json -- npx -y some-mcp-server
```

In a client's configuration file:

```json
{
  "mcpServers": {
    "files": {
      "command": "governance-os-mcp",
      "args": ["--name", "files", "--policy", "/path/policy.json", "--data-dir", "/path/.governance", "--", "npx", "-y", "some-mcp-server"]
    }
  }
}
```

| MCP request | Action |
|---|---|
| `tools/call` | `files.<tool name>` |
| `resources/read` | `files.resources.read`, on the resource's URI |
| `prompts/get` | `files.prompts.get` |
| Everything else | Passed through |

A blocked call returns an ordinary tool error that says so, so the model can continue. An `ask` waits for an answer from the dashboard or `governance-os approve`. If your client has a shorter timeout than `--approval-timeout`, lower the latter.

Try it from the repository: `node examples/mcp-agent/main.mjs`.

**Limits.** Only stdio is supported, not HTTP servers. The agent must not have another route to the server, such as a second entry in its configuration. The proxy sees tool calls but not the model's final answer, so it records evidence and events but produces no receipt. Tested with the official TypeScript MCP SDK, as both client and server.
