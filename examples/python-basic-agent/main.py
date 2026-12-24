"""The smallest useful agent: one tool, both modules."""
from governance_os import Governance


class Agent:
    name = "report-writer"

    def __init__(self):
        self.tools = {"read_file": lambda path: "Sales in Pune grew by 12% in 2025."}

    def run(self, request):
        return self.tools["read_file"](path="sales.txt")


governance = Governance(modules=["consent", "proof"], mode="local")
agent = governance.protect(Agent(), permissions={"read_file": "allow"})

result = agent.run("Prepare my report")

print(result.output)
print([e.source_id for e in result.evidence])
print(result.receipt.claims[0].status.value)
print(result.audit_id)
governance.close()
