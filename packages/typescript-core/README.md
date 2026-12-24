# @governance-os/core

Permission checks and evidence receipts for AI agents. Runs locally, works with any framework, needs no LLM. Node 22.13 or later.

```js
import { Governance } from "@governance-os/core";

const agent = new Governance().protect(
  { tools: { read: async () => "Sales grew by 12% in 2025." }, async run() { return this.tools.read(); } },
  { permissions: { read: "allow" } },
);
const result = await agent.run();
console.log(result.output, result.receipt.summary, result.auditId);
```
