# Policies

A policy maps actions to `allow`, `ask` or `deny`. With no policy, everything is `ask`.

```python
from governance_os import Governance

governance = Governance(mode="memory", policy={
    "id": "office",
    "level": "organization",
    "default": "ask",
    "require_approval_at": "critical",
    "permissions": {"files.read": "allow", "email.*": "ask", "*.delete": "deny"},
    "rules": [
        {"effect": "deny", "action": "files.read", "resource": "file:/secret/*", "reason": "HR only"},
        {"effect": "allow", "action": "deploy.run", "time": {"days": ["mon", "tue", "wed", "thu", "fri"], "start": "09:00", "end": "17:00", "timezone": "UTC"}},
        {"effect": "allow", "action": "reports.export", "user": "ann", "expires_at": "2030-01-01T00:00:00Z"},
    ],
})
for action, resource in [("files.read", "file:/a"), ("files.read", "file:/secret/pay"), ("photos.delete", "x"), ("email.send", "x")]:
    d = governance.evaluate(action, resource)
    print(action, resource, d.effect.value, "-", d.reason)
```

`evaluate` only reports. It never authorises anything.

## Who a policy covers

`level` is `organization`, `user`, `agent`, `tool` or `session`. Adding `"agent": "assistant"`, `"user": "ann"` or `"session": "s1"` sets the level for you.

## Which rule wins

1. A matching organization `deny` always wins.
2. An organization rule with `"override": true` comes next. It is the only thing that beats a deny at a lower level.
3. Any other matching `deny`.
4. Within a level, the most specific rule. If two are equally specific, `ask`.
5. Across levels, the strictest result. A session can narrow what an agent may do, never widen it.
6. If no rule matches: the strictest `default`, or `ask` if there is none.

After that, risk thresholds, hooks and plugins can only make the result stricter. An approval turns `ask` into allowed, and never affects a `deny`. If anything goes wrong while deciding, the call is blocked.

`*` matches any characters, including `/` and `.`. Matching is case-sensitive.

## Changing policies

Policies passed to `Governance(...)` live in your code. Others are stored in the data directory and apply to every process that uses it, from its next call:

```python
from governance_os import Governance

governance = Governance()
print(governance.set_policy({"id": "no-payments", "permissions": {"payments.*": "deny"}}, actor="ann"))  # version 1
print(governance.evaluate("payments.send").effect.value)
governance.delete_policy("no-payments", actor="ann")
```

Or use the dashboard, or `governance-os set-policy policy.json`. A change takes effect before the next gate; it does not stop a tool that is already running. Agents cannot change policy: these methods refuse to run inside an agent's run, and stored policies edited outside the SDK block every call until they are repaired.

## Risk

Risk (`LOW` to `CRITICAL`) comes from the action's name and is shown to whoever approves. Add rules with `risk_rules=[{"pattern": "crm.export", "level": "high"}]`. Risk alone never allows anything. The policy file format is in [policy.schema.json](../../schemas/policies/policy.schema.json).
