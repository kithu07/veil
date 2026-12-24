# Reading a receipt

```python
from governance_os import Governance, render_text, verify_receipt

governance = Governance(modules=["proof"], sign_receipts=True)      # signing needs the "signing" extra
read = governance.protect_tool(lambda: {"url": "https://example.org/r", "title": "Report", "content": "Exports fell by 8% in 2025."}, name="read")
with governance.execution("writer") as run:
    read()
    receipt = run.finish("Exports rose by 8% in 2025. The minister resigned in June.").receipt

print(render_text(receipt))
print(verify_receipt(receipt, governance.keyring.public_key()[1]))
```

## Statuses

| Status | What was found |
|---|---|
| `SUPPORTED` | A fully retrieved source says nearly the same thing, with the same figures |
| `PARTIALLY_SUPPORTED` | A source covers part of it, or only a search snippet matches |
| `CONTRADICTED` | A source on the same subject gives a different figure or states the opposite. If another source agrees, `conflict` is true |
| `INSUFFICIENT_EVIDENCE` | Nothing retrieved in this run says it |
| `UNVERIFIABLE` | An opinion or recommendation, or too little text to compare |
| `NOT_CHECKED` | It was not examined, for example because verification failed |

`SUPPORTED` means *a source said so*, not that it is true.

There is deliberately no overall confidence score. `assessment` reports three separate things instead: `relevance` (word overlap, 0 to 1), `evidence_quality` (full source, snippet, or asserted) and `method_strength`.

## How statements are compared

The built-in checker (`lexical-v1`) compares words, numbers, negation and common opposites. It is fast, repeatable and explainable, and it does not understand meaning: a good paraphrase can come back as `INSUFFICIENT_EVIDENCE`, and a cleverly worded false statement can match. It is written for English. Supply your own `verifier`, or a [plugin](../plugins/README.md), for something stronger.

Statements are found by simple rules too, so some are missed. Read `limitations` in each receipt.

## What the hash and signature show

The hash shows the receipt has not changed since it was created. The signature shows it was made with this server's key. Neither says anything about whether the content is right. Verify with a public key you got from somewhere you trust (`governance-os serve` publishes it at `/v1/signing-key`), never one that came with the receipt.
