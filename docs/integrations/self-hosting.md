# Self-hosting and the HTTP API

The SDK does not need a server. Run one for the dashboard, for approvals from another process, or to gate actions from another language.

```bash
governance-os serve --data-dir .governance --port 8787
```

It prints a link that signs you in as administrator for 12 hours. It listens only on this computer.

## Roles

| Token | Can | Cannot |
|---|---|---|
| `admin` | Everything | |
| `approver --user ann` | See and answer Ann's requests, revoke her grants, read her receipts | See anyone else's, change policy |
| `agent --agent bot` | Ask for a decision and report outcomes | Approve, read, or change anything |

```bash
governance-os token approver --user ann --ttl 3600
```

Tokens cannot be revoked one by one before they expire, so keep them short. Deleting `keys/hmac.key` cancels all of them, but also invalidates every grant and stored policy.

## Beyond one computer

The server speaks plain HTTP. Put a TLS proxy in front, and name the host it will be reached by:

```bash
governance-os serve --host 0.0.0.0 --allow-host governance.example.com
```

There are no user accounts or single sign-on: your backend issues tokens. SQLite suits one machine; do not put the data directory on a network drive.

## Gate an action from any language

```python
import json, threading, time, urllib.error, urllib.request
import uvicorn
from governance_os import Governance
from governance_os.server import create_app

governance = Governance(policy={"id": "p", "permissions": {"report.print": "allow"}})
server = uvicorn.Server(uvicorn.Config(create_app(governance), port=8799, log_level="error"))
threading.Thread(target=server.run, daemon=True).start()
while not server.started:
    time.sleep(0.05)
token = governance.keyring.issue_token("agent", agent_id="printer")

def post(path, body):
    request = urllib.request.Request(f"http://127.0.0.1:8799/v1{path}", json.dumps(body).encode(),
                                     {"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    try:
        return json.load(urllib.request.urlopen(request))
    except urllib.error.HTTPError as refused:
        return json.load(refused)

allowed = post("/authorize", {"action": "report.print", "resource": "report:7", "args": {"copies": 1}})
print(allowed)                                      # ALLOW and an execution_id: now do the work, then report it
print(post(f"/executions/{allowed['execution_id']}/complete", {"result": "printed"}))
print(post("/authorize", {"action": "report.shred"}))  # ASK, with a request_id
server.should_exit = True
```

`/authorize` is cooperative: it cannot stop a caller that ignores the answer. Prefer the SDK where you can.

The full API is described at `/v1/openapi.json` on a running server.

## Backup and upkeep

- Back up the whole data directory, including `keys`. Without the keys, stored policies and grants are rejected.
- `governance-os verify-audit` checks the event log and exits with an error if it was altered. Keep the `head` value it prints somewhere else, to detect a log that was cut short.
- `governance-os export-audit > audit.json`

## Docker

Not required, and no image is published. This repository has no Dockerfile that has been tested.
