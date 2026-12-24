# Wrapping agents

`governance.protect(agent)` makes a shallow copy of your agent, replaces the tools on the copy, and returns a wrapper with the same run method. Your object is not modified.

## What it needs

- A run method: `run`, `invoke`, `arun`, `ainvoke`, `kickoff`, `chat`, or a callable. Name another with `run_method="ask"`.
- Tools in a `tools` attribute, as a dict or list. Name another with `tools="functions"`.

## Check coverage

Interception has limits, so every wrapped agent reports them:

```python
from governance_os import Governance

class Agent:
    def __init__(self):
        self.tools = [self.lookup]
    def lookup(self, key):
        return f"value of {key}"
    def run(self, key):
        return self.tools[0](key)

governance = Governance(policy={"id": "p", "permissions": {"lookup": "allow"}})
agent = governance.protect(Agent(), agent_id="lookup-agent")
print(agent.coverage.protected)
print(agent.coverage.unprotected)
print(agent.coverage.notes)
print(agent.run("colour").output)
```

If an agent has no tools the SDK can find, it still runs, a warning is logged, and only its final answer is examined. Do not treat that as governed.

## Users and sessions

One wrapped agent can serve many people. Grants, receipts and records belong to the user you name:

```python
from governance_os import Governance

class Agent:
    def __init__(self):
        self.tools = {"greet": lambda: "hello"}
    def run(self):
        return self.tools["greet"]()

governance = Governance(policy={"id": "p", "permissions": {"greet": "allow"}})
agent = governance.protect(Agent())
for user in ("ann", "bo"):
    print(user, agent.for_user(user, session_id=f"{user}-1").run().audit_id)
```

The SDK trusts the user ID you give it. Take it from your own authentication, never from the model.

## Three ways in

1. **Agent wrapper**: `protect`, above.
2. **Single tools**: [`protect_tool`](tools.md), for agents you assemble yourself.
3. **Middleware**: `execute` for frameworks with an interception hook, inside `execution` if you want one receipt for several calls.

```python
from governance_os import Governance, ToolSpec

governance = Governance(policy={"id": "p", "permissions": {"weather.get": "allow"}})

@governance.hooks.before_execution
def office_only(request):                     # may only make a decision stricter
    if request.context.get("remote"):
        return {"effect": "ask", "reason": "remote call"}

with governance.execution("my-framework", user_id="sam") as run:
    text = governance.execute(ToolSpec(tool="weather", action="weather.get"), lambda: "Pune reached 31 degrees on Monday.")
    result = run.finish(text)
print(result.receipt.summary)
```

Other hooks: `after_execution`, `on_error`, `on_approval_requested`, `collect_evidence`, `on_receipt`.

## Threads

The current run is tracked per thread and async task. If an agent starts its own threads, wrap the function with `propagate`, or its tools stop with `ContextLost` rather than run without a known user.
