"""Receipt hashing, signing, verification and rendering."""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Union

from ..canonical import canonical_json, sha256_hex
from ..models import Claim, ClaimStatus, EvidenceReceipt, ReceiptSummary
from ..security import Keyring, verify_signature

_UNHASHED = ("receipt_hash", "signature_algorithm", "key_id", "signature")


def receipt_hash(receipt: Union[EvidenceReceipt, Dict[str, Any]]) -> str:
    """SHA-256 of the canonical receipt without its own hash and signature fields."""
    body = receipt.model_dump(mode="json") if isinstance(receipt, EvidenceReceipt) else dict(receipt)
    body["integrity"] = {k: v for k, v in body["integrity"].items() if k not in _UNHASHED}
    return sha256_hex(canonical_json(body))


def seal(receipt: EvidenceReceipt, keyring: Optional[Keyring]) -> EvidenceReceipt:
    integrity = receipt.integrity.model_copy(update={"receipt_hash": receipt_hash(receipt)})
    if keyring:
        key_id, signature = keyring.sign(integrity.receipt_hash)
        integrity = integrity.model_copy(update={"signature_algorithm": "Ed25519", "key_id": key_id, "signature": signature})
    return receipt.model_copy(update={"integrity": integrity})


def verify_receipt(receipt: Union[EvidenceReceipt, Dict[str, Any]], public_key: Optional[str] = None) -> Dict[str, Any]:
    """`public_key` must come from somewhere you trust, never from the receipt itself."""
    body = receipt.model_dump(mode="json") if isinstance(receipt, EvidenceReceipt) else receipt
    integrity = body["integrity"]
    hash_ok = receipt_hash(body) == integrity.get("receipt_hash")
    signature = None
    if integrity.get("signature"):
        signature = (verify_signature(public_key, integrity["signature"], integrity["receipt_hash"])
                     if public_key else None)
    return {"hash_valid": hash_ok, "signed": bool(integrity.get("signature")), "signature_valid": signature}


def summarise(claims: List[Claim]) -> ReceiptSummary:
    n = {s: sum(c.status is s for c in claims) for s in ClaimStatus}
    return ReceiptSummary(
        total_claims=len(claims), supported=n[ClaimStatus.SUPPORTED],
        partially_supported=n[ClaimStatus.PARTIALLY_SUPPORTED], contradicted=n[ClaimStatus.CONTRADICTED],
        unverified=n[ClaimStatus.INSUFFICIENT_EVIDENCE] + n[ClaimStatus.UNVERIFIABLE] + n[ClaimStatus.NOT_CHECKED])


def render_text(r: EvidenceReceipt) -> str:
    s = r.summary
    index = {e.id: i + 1 for i, e in enumerate(r.sources)}
    lines = [f"Evidence receipt {r.receipt_id}", f"Agent {r.agent_id} · execution {r.execution_id} · {r.generated_at}",
             f"Execution {r.execution_status}", "",
             f"{s.total_claims} claims: {s.supported} supported, {s.partially_supported} partly supported, "
             f"{s.contradicted} contradicted, {s.unverified} unverified", ""]
    for c in r.claims:
        refs = " ".join(f"[{index[e]}]" for e in c.evidence_ids if e in index)
        lines.append(f"  {c.status.value:<22} {c.text} {refs}".rstrip())
        lines.append(f"  {'':<22} {c.explanation}")
        lines += [f"  {'':<22} ! {x}" for x in c.limitations]
    if r.sources:
        lines += ["", "Sources retrieved"]
        lines += [f"  [{i + 1}] {e.title or e.source_id} — {e.source_url or e.source_id} "
                  f"({e.completeness}, {e.retrieved_at}, sha256 {e.content_hash[:12]})" for i, e in enumerate(r.sources)]
    problems = [c for c in r.citations if c.issue]
    if problems:
        lines += ["", "Citation problems"] + [f"  {c.url}: {c.issue}" for c in problems]
    if r.actions:
        lines += ["", "Actions"] + [f"  {a.outcome:<9} {a.action} on {a.resource}"
                                    + (f" ({a.decision})" if a.decision else "") for a in r.actions]
    lines += ["", "Limitations"] + [f"  - {x}" for x in r.limitations]
    i = r.integrity
    lines += ["", f"{i.algorithm} {i.receipt_hash}", f"Signed with key {i.key_id}" if i.signature else "Not signed"]
    return "\n".join(lines)
