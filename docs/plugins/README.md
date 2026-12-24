# Writing a plugin

A plugin is an object with a manifest and any of four hooks. All hooks take and return plain JSON, so a plugin written in Python works with the TypeScript SDK, and the reverse.

| Hook | Receives | Returns | Needs |
|---|---|---|---|
| `before_execution` | The request | `None`, or `{"effect": "ASK" or "DENY", "reason": "..."}` | `decide` |
| `after_execution` | What ran | A list of objects to add to the audit log | `events.write` |
| `collect_evidence` | What ran | A list of `{"source_id", "text", "source_type", "title", "source_url", "completeness"}` | `evidence.write` |
| `verify_claims` | `{"claims": [...], "evidence": [...]}` | A list of `{"claim_id", "status", "evidence_ids", "explanation"}` | `verify` |

`initialize(config)` and `shutdown()` are optional. Three more capabilities control what a plugin sees: `args.read`, `output.read` and `evidence.read`. Without them, those fields are left out.

## A complete plugin

```python
from governance_os import ActionDenied, Governance

class SpendingLimit:
    manifest = {
        "id": "spending-limit", "name": "Spending limit", "version": "1.0.0", "category": "policy",
        "required_capabilities": ["decide", "args.read"],
        "config_schema": {"type": "object", "required": ["max"], "properties": {"max": {"type": "number"}}},
    }
    def initialize(self, config):
        self.max = config["max"]
    def before_execution(self, request):
        amount = (request.get("args_preview") or {}).get("amount", 0)
        if amount > self.max:
            return {"effect": "DENY", "reason": f"{amount} is over the limit of {self.max}"}

governance = Governance(mode="memory", policy={"id": "p", "permissions": {"*": "allow"}})
governance.register_plugin(SpendingLimit(), trusted=True, grant=["decide", "args.read"], config={"max": 100})
buy = governance.protect_tool(lambda amount: f"bought for {amount}", name="buy")
print(buy(amount=20))
try:
    buy(amount=500)
except ActionDenied as reason:
    print(reason)
```

## Run it in its own process

`trusted=True` means you have reviewed the code: an in-process plugin can read everything your program can. For anything else, end the plugin file with `serve(MyPlugin())` (Python) or `servePlugin(plugin)` (TypeScript), and register the command. See the [business hours example](../../examples/plugin-business-hours/main.py).

The child process gets no environment variables beyond `PATH` and `LANG`, sees only what you granted, and is killed if it takes longer than `timeout`. It is restarted up to three times. It still runs as your operating system user, so it could read your files. Use a container or a separate user for code you do not trust at all.

## Rules the SDK enforces

- Plugins can make a decision stricter, never looser.
- You must grant every required capability by name, and cannot grant one the plugin did not ask for.
- If `before_execution` fails, times out or answers nonsense, the action is blocked. If a later hook fails, the run continues and the failure is recorded, added to `warnings`, and shown in the dashboard.
- A verifier must cite evidence that was really captured to call a claim supported or contradicted.
- Evidence and events from a plugin always carry its ID.
- The plugin API version is `1.0`. Plugins for another major version are refused.

Without writing a plugin, you can also pass your own `extractor`, `verifier` or `storage` to `Governance`.
