# Protecting tools

`protect_tool` accepts a function or an object with methods.

- For a function, the action is its name: `send_email`.
- For an object, each public method is its own action: `email.send`. Methods called `run`, `invoke`, `call` or `execute` use the tool's name alone.

```python
from governance_os import ConsentRequired, Governance

class Files:
    def read(self, path): return f"contents of {path}"
    def write(self, path, text): return "saved"

governance = Governance(on_ask="raise")       # raise instead of waiting, for programs that cannot block
files = governance.protect_tool(
    Files(), name="files",
    permissions={"read": "allow", "write": "ask"},
    methods={"read": {"resource": "file:{path}"},
             "write": {"resource": "file:{path}", "consequence": "The file is replaced", "reversible": False}},
)
print(files.read("a.txt"))
try:
    files.write("a.txt", "new")
except ConsentRequired as waiting:
    print("ask someone about", waiting.request_id)
```

## Describe the call

| Option | Purpose |
|---|---|
| `resource` | What is touched. A template over the arguments (`"file:{path}"`) or a function. Policies and approvals match on it |
| `purpose`, `consequence`, `reversible`, `data_shared` | Shown to the person deciding. Anything you leave out is shown as "Not stated" |
| `resource_version` | Returns the resource's current version. If it changes between approval and execution, the call is blocked |
| `idempotency_key` | Returns a key. A second call with the same key is blocked, even after a timeout |
| `timeout` (`timeoutMs`) | Stop waiting after this long. The outcome is recorded as unknown, because the tool may still finish |
| `evidence` | `False` to skip capture, or a function that maps the result to [evidence](evidence.md) |
| `context` | Extra facts for hooks and risk, such as `{"item_count": 500}` |

If a resource or key function fails, the call is blocked: the SDK will not act on something it cannot describe.

You can keep the description beside the tool, without needing a `Governance` object there:

```python
from governance_os import Governance, tool_spec

@tool_spec(action="files.read", resource="file:{path}")
def read_file(path):
    return f"contents of {path}"

governance = Governance(policy={"id": "p", "permissions": {"files.*": "allow"}})
print(governance.protect_tool(read_file)(path="a.txt"))
```

## What to expect

- Arguments are copied before approval, so changing them afterwards has no effect on the approved call.
- The wrapper exposes public methods and attributes only. It cannot be modified, and keeps no ordinary reference to the original.
- Keep only the protected version in your agent. Anyone holding the original can call it.
