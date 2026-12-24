# Python in five minutes

Install first: `python3 -m pip install "./packages/python-core[server,signing]"`

## 1. Wrap your agent

An agent is any object with a `run` method and its tools in a `tools` dict or list. Nothing in it changes.

```python
from governance_os import ActionDenied, Governance

class Assistant:
    name = "assistant"
    def __init__(self):
        self.tools = {
            "read_file": lambda path: "The Pune office opened in March 2021.",
            "delete_file": lambda path: "deleted",
        }
    def run(self, request):
        if "delete" in request:
            return self.tools["delete_file"](path="old.txt")
        return self.tools["read_file"](path="history.txt")

governance = Governance(user_id="sam")
agent = governance.protect(Assistant(), permissions={"read_file": "allow", "delete_file": "deny"})

result = agent.run("When did the office open?")
print(result.output)
print(result.receipt.summary)
print(agent.coverage)            # which tools are governed, and what is not

try:
    agent.run("delete the old file")
except ActionDenied as reason:
    print(reason)                # the tool was never called
```

## 2. Ask a person

`"ask"` pauses the call until someone answers. Give a handler, or leave it out and answer from the dashboard or the command line.

```python
from governance_os import Governance

def answer(request):
    print(f"{request.agent_id} wants {request.action} on {request.resource}: {request.args_preview}")
    return True                  # or False, or an ApprovalDecision. None leaves it waiting for someone else

governance = Governance(user_id="sam", approval_handler=answer)
send = governance.protect_tool(lambda to, body: f"sent to {to}", name="send_email", permissions="ask", resource="email:{to}",
                               consequence="An email leaves your mailbox", reversible=False)
print(send(to="bo@example.com", body="Hello"))
```

An approval covers those exact arguments, once. To cover more, return `ApprovalDecision.approve("session")` or `ApprovalDecision.approve("duration", duration_seconds=900)`.

## 3. See what happened

```bash
governance-os serve
```

Run it in the folder that contains `.governance`, and open the link it prints.

Next: [policies](../guides/policies.md), [protecting tools](../guides/tools.md), [reading a receipt](../guides/receipts.md).
