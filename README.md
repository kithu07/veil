# Governance OS

Put a permission check in front of what an AI agent does, and a receipt behind what it says.

- **Consent** decides whether each tool call is allowed, denied, or needs a person to approve it. A denied call never reaches the tool.
- **Proof** records what the agent actually retrieved, compares each statement in its answer with those sources, and issues a receipt that shows if it was edited.

Use either or both. They run inside your process, in Python or TypeScript, with a local SQLite file. There is no cloud account, no required server, and no LLM involved in any decision.

> **Status: 0.1.0, alpha.** The packages are not published to PyPI or npm yet, so install them from this repository. Read [what it does not protect against](docs/security/limitations.md) before relying on it.

## Install

```bash
python3 -m pip install "./packages/python-core[server,signing]"
```

TypeScript (Node 22.13 or later):

```bash
npm install && npm run build -w @governance-os/core
```

[All installation options](docs/getting-started/installation.md)

## Wrap an agent

```python
from governance_os import Governance

class YourAgent:                       # any object with a run method and a "tools" dict or list
    tools = {"read_sales": lambda: "Sales in Pune grew by 12% in 2025."}
    def run(self, request):
        return self.tools["read_sales"]()

governance = Governance(modules=["consent", "proof"], mode="local")
agent = governance.protect(YourAgent(), permissions={"read_sales": "allow"})

result = agent.run("Prepare my report")

print(result.output)
print(result.evidence)                 # what was retrieved
print(result.receipt.claims[0].status) # SUPPORTED
print(result.audit_id)
```

The same in TypeScript:

```js
import { Governance } from "@governance-os/core";

const yourAgent = {
  tools: { readSales: async () => "Sales in Pune grew by 12% in 2025." },
  async run() { return this.tools.readSales(); },
};
const governance = new Governance({ modules: ["consent", "proof"], mode: "local" });
const agent = governance.protect(yourAgent, { permissions: { readSales: "allow" } });

const result = await agent.run({ input: "Prepare my report" });
console.log(result.output, result.evidence, result.auditId);
```

Or protect one tool:

```python
from governance_os import ActionDenied, Governance

class Email:
    def read(self): return ["Lunch on Friday?"]
    def send(self, to, body): return "sent"
    def delete(self, message_id): return "deleted"

governance = Governance()
email = governance.protect_tool(Email(), permissions={"send": "ask", "read": "allow", "delete": "deny"})

print(email.read())
try:
    email.delete(1)
except ActionDenied as reason:
    print(reason)                      # Email.delete never ran
```

## See it working

```bash
python3 apps/demo/demo.py
```

```bash
python3 apps/demo/demo.py --serve
```

The first runs six scenarios with a research assistant and checks each result. The second then opens the dashboard with a real request waiting for your answer. Both use local stand-ins for email, calendar and documents.

## Documentation

| Start | Use | Extend and run |
|---|---|---|
| [Installation](docs/getting-started/installation.md) | [Wrapping agents](docs/guides/agents.md) | [Plugins](docs/plugins/README.md) |
| [Python in five minutes](docs/getting-started/python.md) | [Protecting tools](docs/guides/tools.md) | [MCP servers](docs/integrations/mcp.md) |
| [TypeScript in five minutes](docs/getting-started/typescript.md) | [Policies](docs/guides/policies.md) | [LangChain and LangGraph](docs/integrations/langchain.md) |
| [Architecture](docs/architecture/architecture.md) | [Approval interface](docs/guides/approval-ui.md) | [Self-hosting and the HTTP API](docs/integrations/self-hosting.md) |
| [API reference](docs/api/README.md) | [Collecting evidence](docs/guides/evidence.md) | [Troubleshooting](docs/troubleshooting.md) |
| [Implementation report](docs/implementation-report.md) | [Reading a receipt](docs/guides/receipts.md) | [Security](docs/security/threat-model.md), [limits](docs/security/limitations.md), [failure behaviour](docs/security/failure-behaviour.md) |

## Packages

| Package | What it is |
|---|---|
| `governance-os` | Python SDK, command line, HTTP server and dashboard |
| `@governance-os/core` | TypeScript SDK. A native engine that shares the Python SDK's data directory |
| `@governance-os/react-consent-ui` | Approval prompt: React component, hook, and a framework-free controller |
| `governance-os-mcp` | Proxy that governs any MCP server over stdio |
| `governance-os-langchain` | Governed LangChain tools |

Licensed under [Apache 2.0](LICENSE). See [CONTRIBUTING](CONTRIBUTING.md).
