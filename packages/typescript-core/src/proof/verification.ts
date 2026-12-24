/**
 * Deterministic claim-to-evidence mapping by term overlap plus number, negation and antonym checks.
 * It measures whether a source says something close to the claim. It does not decide what is true.
 */
import { nowIso } from "../canonical.js";
import type { Assessment, Claim, ClaimStatus } from "../models.js";
import { Redactor } from "../redaction.js";
import type { LiveEvidence } from "./evidence.js";
import { analyse, opposed, splitSentences, type Analysis, type NumberFound } from "./text.js";

const [SUPPORT, PARTIAL, CONTRADICT, MAX_CLAIMS, MAX_SENTENCES] = [0.8, 0.5, 0.75, 200, 5000];
export interface ClaimVerifier { readonly name: string; verify(claims: Claim[], evidence: LiveEvidence[]): Claim[] | Promise<Claim[]> }

/** An agent cannot be its own source. */
export const usable = ({ item }: LiveEvidence): boolean => item.captured_by !== "agent" && item.source_type !== "agent_output"
  && item.observation !== "model_interpretation" && item.observation !== "inference";

function compareNumbers(claim: NumberFound[], source: NumberFound[]): [number, string[]] {
  const same = (c: NumberFound, s: NumberFound) => c.kind === s.kind && Math.abs(c.value - s.value) <= c.tolerance + 1e-9 * Math.max(1, Math.abs(c.value));
  const unmatched = claim.filter((c) => !source.some((s) => same(c, s)));
  const spare = source.filter((s) => !claim.some((c) => same(c, s)));
  return [unmatched.length, unmatched.filter((c) => spare.some((s) => s.kind === c.kind && (s.unit === c.unit || !c.unit || !s.unit))).map((c) => c.kind)];
}

type Verdict = "support" | "partial" | "contradict";
function compare(claim: Analysis, sentence: Analysis, documentTerms: Set<string>): [Verdict | "none", number, string] {
  if (!claim.terms.size) return ["none", 0, ""];
  const flipped = opposed(claim.terms, sentence.terms);
  const shared = new Set([...claim.terms].filter((t) => sentence.terms.has(t) || flipped.has(t)));
  const relevance = Math.round((shared.size / claim.terms.size) * 1e4) / 1e4;
  const missing = [...claim.keyTerms].filter((t) => !shared.has(t));
  const [unmatched, conflicts] = compareNumbers(claim.numbers, sentence.numbers);
  if (relevance >= CONTRADICT && claim.terms.size >= 2 && !missing.length) {
    if (flipped.size > 0 !== (claim.negated !== sentence.negated)) return ["contradict", relevance, "the source states the opposite"];
    // Different year *and* different value usually means a different period, not a disagreement.
    if (conflicts.length && !(conflicts.includes("year") && new Set(conflicts).size > 1)) return ["contradict", relevance, "the source gives a different figure"];
  }
  if (missing.length) {
    return missing.every((t) => documentTerms.has(t)) && relevance >= PARTIAL && !unmatched
      ? ["partial", relevance, "the matching passage does not name the subject; the document does"] : ["none", relevance, ""];
  }
  if (relevance >= SUPPORT && !unmatched) return ["support", relevance, "a retrieved source contains matching text"];
  if (relevance >= PARTIAL && (!unmatched || relevance >= 0.6))
    return ["partial", relevance, unmatched ? "the source matches but does not contain every figure" : "the source covers only part of the claim"];
  return ["none", relevance, ""];
}

interface Document { live: LiveEvidence; sentences: Analysis[]; terms: Set<string> }
interface Hit { score: number; live: LiveEvidence; text: string; why: string }

export class LexicalVerifier implements ClaimVerifier {
  readonly name = "lexical-v1";
  constructor(private readonly redactor = new Redactor()) {}

  verify(claims: Claim[], evidence: LiveEvidence[]): Claim[] {
    let budget = MAX_SENTENCES;
    let truncated = false;
    const documents = evidence.filter(usable).map((live): Document => {
      const all = live.text.split("\n").filter((l) => l.trim()).flatMap(splitSentences);
      truncated ||= all.length > budget;
      const sentences = all.slice(0, budget).map(analyse);
      budget -= sentences.length;
      return { live, sentences, terms: new Set([...sentences.flatMap((s) => [...s.terms]), ...analyse(live.item.title ?? "").terms]) };
    });
    const out = claims.map((c, i): Claim => i < MAX_CLAIMS ? this.#one(c, documents) : { ...c, status: "NOT_CHECKED", explanation: `only the first ${MAX_CLAIMS} claims are checked` });
    return truncated ? out.map((c) => ({ ...c, limitations: [...c.limitations, "the evidence was too long to search in full"] })) : out;
  }

  #one(claim: Claim, documents: Document[]): Claim {
    const base = { ...claim, method: this.name, verified_at: nowIso() };
    if (!claim.assessable) return { ...base, status: "UNVERIFIABLE", explanation: "this reads as an opinion or recommendation" };
    const target = analyse(claim.text);
    if (!target.terms.size) return { ...base, status: "UNVERIFIABLE", explanation: "there is not enough text to compare" };
    const best: Record<Verdict, Hit[]> = { support: [], partial: [], contradict: [] };
    let relevance = 0;
    for (const { live, sentences, terms } of documents) {
      const top: Partial<Record<Verdict, Hit>> = {};
      for (const sentence of sentences) {
        const [verdict, score, why] = compare(target, sentence, terms);
        relevance = Math.max(relevance, score);
        if (verdict !== "none" && score > (top[verdict]?.score ?? -1)) top[verdict] = { score, live, text: sentence.text, why };
      }
      if (top.support && live.item.completeness !== "full") {
        top.partial = { ...top.support, why: "only a search snippet matches; the full source was not retrieved" };
        delete top.support;
      }
      if (top.support) delete top.partial;
      for (const [verdict, hit] of Object.entries(top) as Array<[Verdict, Hit]>) best[verdict].push(hit);
    }
    for (const group of Object.values(best)) group.sort((a, b) => b.score - a.score);
    const { support, partial, contradict } = best;
    let [status, chosen, why]: [ClaimStatus, Hit[], string] = ["INSUFFICIENT_EVIDENCE", [],
      documents.length ? "no retrieved source contains matching text" : "no usable evidence was captured during this execution"];
    if (contradict.length) [status, chosen, why] = ["CONTRADICTED", contradict, contradict[0]!.why + (support.length ? "; another retrieved source supports the claim" : "")];
    else if (support.length) [status, chosen, why] = ["SUPPORTED", support, support[0]!.why];
    else if (partial.length) [status, chosen, why] = ["PARTIALLY_SUPPORTED", partial, partial[0]!.why];
    const backing = support.length ? support : partial;
    const byUrl = new Map(documents.map(({ live }) => [live.item.source_url ?? live.item.source_id, live.item.id]));
    const used = new Set([...backing, ...contradict].map((h) => h.live.item.id));
    const limitations = [...claim.limitations];
    for (const url of claim.citations) {
      if (!byUrl.has(url)) limitations.push(`cites ${url}, which was not retrieved during this execution`);
      else if (!used.has(byUrl.get(url)!)) limitations.push(`cites ${url}, but that source does not contain matching text`);
    }
    let [quality, strength]: [Assessment["evidence_quality"], Assessment["method_strength"]] = ["none", "none"];
    const top = chosen[0];
    if (top) {
      quality = top.live.item.completeness !== "full" ? "snippet" : top.live.item.captured_by === "runtime" ? "full_source" : "asserted";
      strength = top.score >= 0.95 && status !== "PARTIALLY_SUPPORTED" ? "strong" : top.score >= SUPPORT && quality !== "snippet" ? "moderate" : "weak";
    }
    const excerpts = (hits: Hit[]) => hits.map((h) => ({ evidence_id: h.live.item.id, text: this.redactor.text(h.text).slice(0, 400) }));
    return {
      ...base, status, explanation: why, conflict: contradict.length > 0 && support.length > 0,
      evidence_ids: [...new Set([...contradict, ...backing].map((h) => h.live.item.id))], supporting: excerpts(backing), contradicting: excerpts(contradict),
      limitations, assessment: { relevance, evidence_quality: quality, method_strength: strength },
    };
  }
}
