# Collecting evidence

With the proof module on, the result of every protected tool call is recorded as evidence: where it came from, when, a hash of the content, and a redacted excerpt.

Results shaped like `{"url" or "path", "title", "content"}`, or lists of them, become one item each. A result with only a `snippet` is marked as a snippet, and can never fully support a claim. Anything else becomes a single tool result.

For other shapes, map them yourself:

```python
from governance_os import Capture, Governance, SourceType

def rows_as_evidence(result, call):
    return [Capture(SourceType.DATABASE, f"orders:{r['id']}", f"Order {r['id']} shipped on {r['shipped']}.") for r in result]

governance = Governance(modules=["proof"])
query = governance.protect_tool(lambda: [{"id": 7, "shipped": "3 May 2025"}], name="orders", evidence=rows_as_evidence)
with governance.execution("shipping") as run:
    query()
    result = run.finish("Order 7 shipped on 3 May 2025.")
print(result.receipt.claims[0].status.value, result.evidence[0].source_id)
```

## Who captured it matters

| `captured_by` | Meaning | Can support a claim |
|---|---|---|
| `runtime` | The SDK saw the tool return it | Yes |
| `application` | Your code registered it with `register_evidence`, outside a run | Yes, labelled as asserted |
| `plugin:<id>` | A plugin added it | Yes, labelled as asserted |
| `agent` | Registered from inside an agent's run | No |

A tool that mostly repeats what the agent passed in is detected and does not count either. An agent cannot be its own source.

## Privacy

```python
from governance_os import EvidenceConfig, Governance

governance = Governance(evidence=EvidenceConfig(store="none", retention_days=30), redact_patterns=[r"EMP-\d{5}"])
print(governance.redactor.text("Ask EMP-12345 or bo@example.com, key sk-proj-abcdefghijklmnopqrstuvwx"))
```

- `store="none"` keeps hashes and metadata but no text.
- `retention_days` deletes older evidence when the SDK starts. Receipts and the audit log are kept.
- Common credentials are redacted before anything is written. Redaction works on patterns, so it can miss things.

## Links

By default, cited links are only compared with what was retrieved. `check_links=True` also opens them: public addresses only, with no cookies or credentials, at most five redirects, each checked again.
