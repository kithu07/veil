"""Deterministic claim-to-evidence mapping.

It measures whether a source *says* something close to the claim, by term overlap plus number,
negation and antonym checks. It does not understand language and does not decide what is true.
"""
from __future__ import annotations

from typing import Dict, List, Optional, Protocol, Sequence, Tuple

from ..canonical import now_iso
from ..models import Assessment, Claim, ClaimStatus, Excerpt, Observation, SourceType
from ..redaction import Redactor
from .evidence import LiveEvidence
from .text import Analysis, Number, analyse, opposed, split_sentences

SUPPORT, PARTIAL, CONTRADICT = 0.8, 0.5, 0.75
MAX_CLAIMS, MAX_SENTENCES = 200, 5000


class ClaimVerifier(Protocol):
    name: str

    def verify(self, claims: Sequence[Claim], evidence: Sequence[LiveEvidence]) -> List[Claim]: ...


def usable(live: LiveEvidence) -> bool:
    """An agent cannot be its own source."""
    item = live.item
    return (item.captured_by != "agent" and item.source_type is not SourceType.AGENT_OUTPUT
            and item.observation not in (Observation.MODEL_INTERPRETATION, Observation.INFERENCE))


def _numbers(claim: Sequence[Number], source: Sequence[Number]) -> Tuple[int, List[str]]:
    """How many claim numbers are absent from the source, and which kinds directly conflict."""
    def same(c: Number, s: Number) -> bool:
        return c.kind == s.kind and abs(c.value - s.value) <= c.tolerance + 1e-9 * max(1.0, abs(c.value))
    unmatched = [c for c in claim if not any(same(c, s) for s in source)]
    spare = [s for s in source if not any(same(c, s) for c in claim)]
    return len(unmatched), [c.kind for c in unmatched if any(s.kind == c.kind and (s.unit == c.unit or not c.unit or not s.unit) for s in spare)]


def compare(claim: Analysis, sentence: Analysis, document_terms: "set[str]") -> Tuple[str, float, str]:
    """Returns (support | partial | contradict | none, relevance, explanation)."""
    if not claim.terms:
        return "none", 0.0, ""
    flipped = opposed(claim.terms, sentence.terms)
    shared = (claim.terms & sentence.terms) | flipped
    relevance = round(len(shared) / len(claim.terms), 4)
    missing_keys = claim.key_terms - shared
    unmatched, conflicts = _numbers(claim.numbers, sentence.numbers)
    if relevance >= CONTRADICT and len(claim.terms) >= 2 and not missing_keys:
        if bool(flipped) != (claim.negated != sentence.negated):
            return "contradict", relevance, "the source states the opposite"
        # Different year *and* different value usually means a different period, not a disagreement.
        if conflicts and not ("year" in conflicts and len(set(conflicts)) > 1):
            return "contradict", relevance, "the source gives a different figure"
    if missing_keys:
        if missing_keys <= document_terms and relevance >= PARTIAL and not unmatched:
            return "partial", relevance, "the matching passage does not name the subject; the document does"
        return "none", relevance, ""
    if relevance >= SUPPORT and not unmatched:
        return "support", relevance, "a retrieved source contains matching text"
    if relevance >= PARTIAL and (not unmatched or relevance >= 0.6):
        return "partial", relevance, ("the source matches but does not contain every figure" if unmatched
                                      else "the source covers only part of the claim")
    return "none", relevance, ""


class LexicalVerifier:
    name = "lexical-v1"

    def __init__(self, redactor: Optional[Redactor] = None) -> None:
        self._redactor = redactor or Redactor()

    def verify(self, claims: Sequence[Claim], evidence: Sequence[LiveEvidence]) -> List[Claim]:
        documents: List[Tuple[LiveEvidence, List[Analysis], "set[str]"]] = []
        budget = MAX_SENTENCES
        truncated = False
        for live in evidence:
            if not usable(live):
                continue
            sentences = [s for line in live.text.split("\n") if line.strip() for s in split_sentences(line)]
            truncated = truncated or len(sentences) > budget
            analysed = [analyse(s) for s in sentences[:budget]]
            budget -= len(analysed)
            terms = set().union(*(a.terms for a in analysed)) if analysed else set()
            documents.append((live, analysed, terms | analyse(live.item.title or "").terms))
        out = [self._one(c, documents) if i < MAX_CLAIMS else c.model_copy(update={
            "status": ClaimStatus.NOT_CHECKED, "explanation": f"only the first {MAX_CLAIMS} claims are checked"})
            for i, c in enumerate(claims)]
        if truncated:
            out = [c.model_copy(update={"limitations": [*c.limitations, "the evidence was too long to search in full"]})
                   for c in out]
        return out

    def _one(self, claim: Claim, documents: Sequence[Tuple[LiveEvidence, List[Analysis], "set[str]"]]) -> Claim:
        base: Dict[str, object] = {"method": self.name, "verified_at": now_iso()}
        if not claim.assessable:
            return claim.model_copy(update={**base, "status": ClaimStatus.UNVERIFIABLE,
                                            "explanation": "this reads as an opinion or recommendation"})
        target = analyse(claim.text)
        if not target.terms:
            return claim.model_copy(update={**base, "status": ClaimStatus.UNVERIFIABLE,
                                            "explanation": "there is not enough text to compare"})
        best: Dict[str, List[Tuple[float, LiveEvidence, str, str]]] = {"support": [], "partial": [], "contradict": []}
        relevance = 0.0
        for live, sentences, terms in documents:
            top: Dict[str, Tuple[float, str, str]] = {}
            for sentence in sentences:
                verdict, score, why = compare(target, sentence, terms)
                relevance = max(relevance, score)
                if verdict != "none" and score > top.get(verdict, (-1.0, "", ""))[0]:
                    top[verdict] = (score, sentence.text, why)
            if "support" in top and live.item.completeness != "full":
                score, text, _ = top.pop("support")
                top["partial"] = (score, text, "only a search snippet matches; the full source was not retrieved")
            if "support" in top:
                top.pop("partial", None)
            for verdict, (score, text, why) in top.items():
                best[verdict].append((score, live, text, why))
        for group in best.values():
            group.sort(key=lambda t: -t[0])

        def excerpts(group: List[Tuple[float, LiveEvidence, str, str]]) -> List[Excerpt]:
            return [Excerpt(evidence_id=live.item.id, text=self._redactor.text(text)[:400]) for _, live, text, _ in group]

        support, partial, contra = best["support"], best["partial"], best["contradict"]
        limits = list(claim.limitations)
        if contra:
            status, chosen = ClaimStatus.CONTRADICTED, contra
            why = contra[0][3] + ("; another retrieved source supports the claim" if support else "")
        elif support:
            status, chosen, why = ClaimStatus.SUPPORTED, support, support[0][3]
        elif partial:
            status, chosen, why = ClaimStatus.PARTIALLY_SUPPORTED, partial, partial[0][3]
        else:
            status, chosen = ClaimStatus.INSUFFICIENT_EVIDENCE, []
            why = ("no retrieved source contains matching text" if documents
                   else "no usable evidence was captured during this execution")
        backing = support or partial
        by_url = {live.item.source_url or live.item.source_id: live.item.id for live, _, _ in documents}
        for url in claim.citations:
            if url not in by_url:
                limits.append(f"cites {url}, which was not retrieved during this execution")
            elif by_url[url] not in {live.item.id for _, live, _, _ in [*backing, *contra]}:
                limits.append(f"cites {url}, but that source does not contain matching text")
        quality = "none"
        if chosen:
            item = chosen[0][1].item
            quality = ("snippet" if item.completeness != "full" else
                       "full_source" if item.captured_by == "runtime" else "asserted")
        strength = ("none" if not chosen else "strong" if chosen[0][0] >= 0.95 and status is not ClaimStatus.PARTIALLY_SUPPORTED
                    else "moderate" if chosen[0][0] >= SUPPORT and quality != "snippet" else "weak")
        return claim.model_copy(update={
            **base, "status": status, "explanation": why, "conflict": bool(contra and support),
            "evidence_ids": list(dict.fromkeys(live.item.id for _, live, _, _ in [*contra, *backing])),
            "supporting": excerpts(backing), "contradicting": excerpts(contra), "limitations": limits,
            "assessment": Assessment(relevance=relevance, evidence_quality=quality, method_strength=strength)})
