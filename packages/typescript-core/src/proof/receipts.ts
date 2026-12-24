/** Receipt hashing, signing, verification and rendering. */
import { canonicalJson, sha256Hex } from "../canonical.js";
import type { Claim, EvidenceReceipt } from "../models.js";
import { verifySignature, type Keyring } from "../security.js";

/** SHA-256 of the canonical receipt without its own hash and signature fields. */
export function receiptHash(receipt: EvidenceReceipt): string {
  const { algorithm, canonicalization } = receipt.integrity;
  return sha256Hex(canonicalJson({ ...receipt, integrity: { algorithm, canonicalization } }));
}
export function seal(receipt: EvidenceReceipt, keyring: Keyring | null): EvidenceReceipt {
  const hash = receiptHash(receipt);
  const signed = keyring?.sign(hash);
  return { ...receipt, integrity: { ...receipt.integrity, receipt_hash: hash,
    ...(signed ? { signature_algorithm: "Ed25519", key_id: signed.keyId, signature: signed.signature } : {}) } };
}
/** `publicKey` must come from somewhere you trust, never from the receipt itself. */
export function verifyReceipt(receipt: EvidenceReceipt, publicKey?: string): { hashValid: boolean; signed: boolean; signatureValid: boolean | null } {
  const { signature, receipt_hash } = receipt.integrity;
  return { hashValid: receiptHash(receipt) === receipt_hash, signed: signature !== null, signatureValid: signature && publicKey ? verifySignature(publicKey, signature, receipt_hash) : null };
}
export function summarise(claims: Claim[]): EvidenceReceipt["summary"] {
  const n = (...s: Array<Claim["status"]>) => claims.filter((c) => s.includes(c.status)).length;
  return { total_claims: claims.length, supported: n("SUPPORTED"), partially_supported: n("PARTIALLY_SUPPORTED"), contradicted: n("CONTRADICTED"),
    unverified: n("INSUFFICIENT_EVIDENCE", "UNVERIFIABLE", "NOT_CHECKED") };
}
export function renderText(r: EvidenceReceipt): string {
  const index = new Map(r.sources.map((s, i) => [s.id, i + 1]));
  const s = r.summary;
  const pad = " ".repeat(25);
  return [
    `Evidence receipt ${r.receipt_id}`, `Agent ${r.agent_id} · execution ${r.execution_id} · ${r.generated_at}`, `Execution ${r.execution_status}`, "",
    `${s.total_claims} claims: ${s.supported} supported, ${s.partially_supported} partly supported, ${s.contradicted} contradicted, ${s.unverified} unverified`, "",
    ...r.claims.flatMap((c) => [
      `  ${c.status.padEnd(22)} ${c.text} ${c.evidence_ids.filter((e) => index.has(e)).map((e) => `[${index.get(e)}]`).join(" ")}`.trimEnd(),
      pad + c.explanation, ...c.limitations.map((l) => `${pad}! ${l}`)]),
    ...(r.sources.length ? ["", "Sources retrieved", ...r.sources.map((e, i) =>
      `  [${i + 1}] ${e.title ?? e.source_id} — ${e.source_url ?? e.source_id} (${e.completeness}, ${e.retrieved_at}, sha256 ${e.content_hash.slice(0, 12)})`)] : []),
    ...(r.citations.some((c) => c.issue) ? ["", "Citation problems", ...r.citations.filter((c) => c.issue).map((c) => `  ${c.url}: ${c.issue}`)] : []),
    ...(r.actions.length ? ["", "Actions", ...r.actions.map((a) => `  ${a.outcome.padEnd(9)} ${a.action} on ${a.resource}${a.decision ? ` (${a.decision})` : ""}`)] : []),
    "", "Limitations", ...r.limitations.map((l) => `  - ${l}`),
    "", `${r.integrity.algorithm} ${r.integrity.receipt_hash}`, r.integrity.signature ? `Signed with key ${r.integrity.key_id}` : "Not signed",
  ].join("\n");
}
