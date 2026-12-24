# TypeScript in five minutes

Needs Node 22.13 or later. [Install the package](installation.md#typescript) first.

## 1. Wrap your agent

```js
import { ActionDenied, Governance } from "@governance-os/core";

const assistant = {
  name: "assistant",
  tools: {
    readFile: async ({ path }) => "The Pune office opened in March 2021.",
    deleteFile: async ({ path }) => "deleted",
  },
  async run(request) {
    return request.includes("delete") ? this.tools.deleteFile({ path: "old.txt" }) : this.tools.readFile({ path: "history.txt" });
  },
};

const governance = new Governance({ userId: "sam" });
const agent = governance.protect(assistant, { permissions: { readFile: "allow", deleteFile: "deny" } });

const result = await agent.run("When did the office open?");
console.log(result.output, result.receipt.summary, agent.coverage);

try {
  await agent.run("delete the old file");
} catch (error) {
  if (!(error instanceof ActionDenied)) throw error;
  console.log(error.message); // the tool was never called
}
await governance.close();
```

Tools are reached through `this.tools`. If your agent captured its tools in a closure instead, protect each one with `protectTool` before you build the agent; `coverage` tells you which case you have.

## 2. Ask a person

```js
import { Governance } from "@governance-os/core";

const governance = new Governance({
  userId: "sam",
  approvalHandler: async (request) => {
    console.log(`${request.agent_id} wants ${request.action} on ${request.resource}`);
    return { approved: true, scope: "once" };
  },
});
const send = governance.protectTool(async ({ to, body }) => `sent to ${to}`, {
  name: "send_email", permissions: "ask", resource: "email:{to}", consequence: "An email leaves your mailbox", reversible: false,
});
console.log(await send({ to: "bo@example.com", body: "Hello" }));
await governance.close();
```

Protected tools always return a promise. Results use camelCase (`auditId`); stored records such as requests, events and receipts keep the snake_case names shared with Python.

## 3. Use the dashboard

The TypeScript SDK writes the same files as the Python one, so the Python server shows and approves its requests:

```bash
governance-os serve --data-dir /path/to/your/project/.governance
```
