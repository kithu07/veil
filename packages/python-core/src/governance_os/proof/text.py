"""Deterministic text analysis shared by extraction and verification. Mirrored in TypeScript."""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import FrozenSet, List, Set, Tuple

from ..canonical import DEFAULTS

STOP = frozenset(DEFAULTS["stopwords"])
NEGATIONS = frozenset(DEFAULTS["negations"])
ABBREVIATIONS = frozenset(DEFAULTS["abbreviations"])
MULTIPLIERS = DEFAULTS["multipliers"]
IRREGULAR = DEFAULTS["irregular_stems"]
APPROX = re.compile(r"\b(?:about|approximately|around|roughly|nearly|almost|over|more than|circa|some)\b", re.I)
_NUMBER = re.compile(
    r"(?<![A-Za-z0-9_.])([$€£₹]?)([0-9]+(?:\.[0-9]+)?)(?:\s*(%|percent\b|" + "|".join(MULTIPLIERS) + r")(?![A-Za-z]))?", re.I)
_WORD = re.compile(r"[^\W_]+")
_BOUNDARY = re.compile(r"([.!?;])([\"'”’)]*)(\s+|$)")


def stem(word: str) -> str:
    word = IRREGULAR.get(word, word)
    n = len(word)
    if n > 4 and word.endswith("ies"):
        return word[:-3] + "y"
    for suffix in ("ing", "ed", "es", "s"):
        if word.endswith(suffix) and n - len(suffix) >= 3 and not (suffix == "s" and word.endswith("ss")):
            word = word[:-len(suffix)]
            if suffix in ("ing", "ed") and len(word) > 3 and word[-1] == word[-2] and word[-1] not in "lsz":
                word = word[:-1]
            break
    return word[:-1] if len(word) > 3 and word.endswith("e") else word


ANTONYMS: List[Tuple[str, str]] = [(stem(a), stem(b)) for a, b in DEFAULTS["antonyms"]]


@dataclass(frozen=True)
class Number:
    value: float
    kind: str  # year | percent | currency | quantity
    unit: str
    tolerance: float


@dataclass
class Analysis:
    text: str
    terms: Set[str] = field(default_factory=set)
    key_terms: Set[str] = field(default_factory=set)
    numbers: List[Number] = field(default_factory=list)
    negated: bool = False


def _clean(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).replace("’", "'")
    text = re.sub(r"(?<=[0-9]),(?=[0-9]{2,3})", "", text)
    text = re.sub(r"'s\b", "", text)
    return re.sub(r"(?<=[A-Za-z])'(?=[A-Za-z])", "", text)


def analyse(text: str) -> Analysis:
    cleaned = _clean(text)
    out = Analysis(text=text)
    approx = bool(APPROX.search(cleaned))

    def number(m: "re.Match[str]") -> str:
        currency, digits, suffix = m.group(1), m.group(2), (m.group(3) or "").lower()
        scale = MULTIPLIERS.get(suffix, 1)
        value = float(digits) * scale
        decimals = len(digits.split(".")[1]) if "." in digits else 0
        if currency:
            kind = "currency"
        elif suffix in ("%", "percent"):
            kind = "percent"
        elif not suffix and not decimals and len(digits) == 4 and 1500 <= value <= 2200:
            kind = "year"
        else:
            kind = "quantity"
        following = _WORD.search(cleaned, m.end())
        unit = ""
        if kind == "quantity" and following and following.start() - m.end() <= 1:
            word = following.group(0).lower()
            unit = "" if word in STOP or word[0].isdigit() else stem(word)
        tolerance = 0.0 if kind == "year" else (10 ** -decimals) * scale / 2
        if approx and kind != "year":
            tolerance = max(tolerance, abs(value) * 0.02)
        out.numbers.append(Number(value, kind, unit, tolerance))
        return " "

    remainder = _NUMBER.sub(number, cleaned)
    for word in _WORD.findall(remainder):
        lower = word.lower()
        if lower in NEGATIONS:
            out.negated = not out.negated
            continue
        if lower in STOP or len(lower) < 2:
            continue
        stemmed = stem(lower)
        out.terms.add(stemmed)
        if word[0].isupper():
            out.key_terms.add(stemmed)
    return out


def split_sentences(text: str) -> List[str]:
    out: List[str] = []
    start = 0
    for m in _BOUNDARY.finditer(text):
        head = text[start:m.start()]
        if m.group(1) == ".":
            last = re.split(r"[\s(]", head)[-1].lower()
            if last in ABBREVIATIONS or re.fullmatch(r"[a-z]", last):
                continue
            following = text[m.end():m.end() + 1]
            if following and following.islower():
                continue
        sentence = text[start:m.end()].strip()
        if sentence:
            out.append(sentence)
        start = m.end()
    tail = text[start:].strip()
    if tail:
        out.append(tail)
    return out


def opposed(a: Set[str], b: Set[str]) -> FrozenSet[str]:
    """Terms of `a` whose antonym is used in `b`."""
    found = set()
    for x, y in ANTONYMS:
        for p, q in ((x, y), (y, x)):
            if p in a and q in b and p not in b and q not in a:
                found.add(p)
    return frozenset(found)
