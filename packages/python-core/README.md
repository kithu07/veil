# governance-os

Permission checks and evidence receipts for AI agents. Runs locally, works with any framework, needs no LLM.

```python
from governance_os import Governance

class Agent:
    tools = {"read": lambda: "Sales grew by 12% in 2025."}
    def run(self, request):
        return self.tools["read"]()

agent = Governance().protect(Agent(), permissions={"read": "allow"})
result = agent.run("Prepare my report")
print(result.output, result.receipt.summary, result.audit_id)
```

Guides, limits and the TypeScript SDK are in the project repository.
