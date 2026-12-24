"""Heuristic claim extraction. Results are potentially incomplete and are labelled that way."""
from __future__ import annotations

import re
from typing import Dict, List, Protocol, Tuple

from ..canonical import DEFAULTS
from ..models import Claim
from .text import analyse, split_sentences

_FENCE = re.compile(r"```[\s\S]*?(?:```|$)")
_REFERENCE = re.compile(r"^\s*(?:[-*]\s*)?\[([0-9A-Za-z]{1,6})\]:?\s+.*?(https?://[^\s)>\]]+)[^\n]*$", re.M)
_LINK = re.compile(r"\[([^\]\n]+)\]\((https?://[^\s)]+)\)")
_URL = re.compile(r"<?(https?://[^\s<>\]\"']+)>?")
_MARK = re.compile(r"\[([0-9A-Za-z]{1,6})\]")
_BULLET = re.compile(r"^\s*(?:[-*•+]|[0-9]{1,3}[.)])\s+")


class ClaimExtractor(Protocol):
    name: str

    def extract(self, text: str) -> List[Claim]: ...


def _trim_url(url: str) -> str:
    while url and url[-1] in ".,;:!?":
        url = url[:-1]
    if url.endswith(")") and url.count("(") < url.count(")"):
        url = url[:-1]
    return url


def find_urls(text: str) -> List[str]:
    return list(dict.fromkeys(_trim_url(u) for u in _URL.findall(text.replace("](", "] ("))))


class HeuristicExtractor:
    name = "heuristic-v1"

    def extract(self, text: str) -> List[Claim]:
        text = _FENCE.sub("\n\n", text)
        refs: Dict[str, str] = {k: _trim_url(u) for k, u in _REFERENCE.findall(text)}
        text = _REFERENCE.sub("", text)
        blocks: List[str] = [""]
        for line in text.split("\n"):
            if not line.strip() or re.match(r"^\s*(?:#{1,6}\s|[-=*_|\s:]{3,}$)", line):
                blocks.append("")
            elif _BULLET.match(line):
                blocks.append(_BULLET.sub("", line))
            else:
                blocks[-1] = (blocks[-1] + " " + line.strip()).strip()
        claims: List[Claim] = []
        for block in blocks:
            for sentence in split_sentences(block):
                clean, citations = self._citations(sentence, refs)
                if len(re.findall(r"[^\W_]+", clean)) == 0:
                    if citations and claims:  # a citation after the full stop belongs to the sentence before
                        merged = list(dict.fromkeys([*claims[-1].citations, *citations]))
                        claims[-1] = claims[-1].model_copy(update={"citations": merged})
                    continue
                claim = self._claim(clean, citations)
                if claim:
                    claims.append(claim)
        return claims

    @staticmethod
    def _citations(sentence: str, refs: Dict[str, str]) -> Tuple[str, List[str]]:
        found: List[str] = []

        def link(m: "re.Match[str]") -> str:
            found.append(_trim_url(m.group(2)))
            return m.group(1)

        def bare(m: "re.Match[str]") -> str:
            url = _trim_url(m.group(1))
            found.append(url)
            return m.group(1)[len(url):]  # punctuation that belongs to the sentence

        def mark(m: "re.Match[str]") -> str:
            if m.group(1) in refs:
                found.append(refs[m.group(1)])
                return ""
            return "" if m.group(1).isdigit() else m.group(0)

        sentence = _MARK.sub(mark, _URL.sub(bare, _LINK.sub(link, sentence)))
        sentence = re.sub(r"\(\s*(?:source|see|via)?:?\s*\)", "", sentence, flags=re.I)
        sentence = re.sub(r"\*\*|__|`", "", sentence)
        sentence = re.sub(r"\s+([.,;!?])", r"\1", re.sub(r"\s+", " ", sentence)).strip()
        return sentence, list(dict.fromkeys(found))

    @staticmethod
    def _claim(text: str, citations: List[str]) -> "Claim | None":
        lower = text.lower()
        if text.endswith("?") or text.endswith(":") or any(lower.startswith(p) for p in DEFAULTS["non_claim_prefixes"]):
            return None
        found = analyse(text)
        if len(found.terms) + len(found.numbers) < 2:
            return None
        return Claim(text=text, citations=citations,
                     assessable=not any(m in lower for m in DEFAULTS["opinion_markers"]))
