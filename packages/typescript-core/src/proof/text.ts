/** Deterministic text analysis. Mirrors governance_os/proof/text.py; schemas/conformance keeps them equal. */
import { DEFAULTS } from "../canonical.js";

const STOP = new Set(DEFAULTS.stopwords);
const NEGATIONS = new Set(DEFAULTS.negations);
const ABBREVIATIONS = new Set(DEFAULTS.abbreviations);
const MULTIPLIERS: Record<string, number> = DEFAULTS.multipliers;
const IRREGULAR: Record<string, string> = DEFAULTS.irregular_stems;
const APPROX = /\b(?:about|approximately|around|roughly|nearly|almost|over|more than|circa|some)\b/i;
const NUMBER = new RegExp(`(?<![A-Za-z0-9_.])([$€£₹]?)([0-9]+(?:\\.[0-9]+)?)(?:\\s*(%|percent\\b|${Object.keys(MULTIPLIERS).join("|")})(?![A-Za-z]))?`, "gi");
const WORD = /[\p{L}\p{N}]+/gu;

export function stem(input: string): string {
  let word = Object.hasOwn(IRREGULAR, input) ? IRREGULAR[input]! : input;
  const n = word.length;
  if (n > 4 && word.endsWith("ies")) return word.slice(0, -3) + "y";
  for (const suffix of ["ing", "ed", "es", "s"]) {
    if (word.endsWith(suffix) && n - suffix.length >= 3 && !(suffix === "s" && word.endsWith("ss"))) {
      word = word.slice(0, -suffix.length);
      if ((suffix === "ing" || suffix === "ed") && word.length > 3 && word.at(-1) === word.at(-2) && !"lsz".includes(word.at(-1)!)) word = word.slice(0, -1);
      break;
    }
  }
  return word.length > 3 && word.endsWith("e") ? word.slice(0, -1) : word;
}
const ANTONYMS = DEFAULTS.antonyms.map(([a, b]) => [stem(a!), stem(b!)] as const);

export interface NumberFound { value: number; kind: "year" | "percent" | "currency" | "quantity"; unit: string; tolerance: number }
export interface Analysis { text: string; terms: Set<string>; keyTerms: Set<string>; numbers: NumberFound[]; negated: boolean }

export function analyse(text: string): Analysis {
  const cleaned = text.normalize("NFKC").replaceAll("’", "'").replace(/(?<=[0-9]),(?=[0-9]{2,3})/g, "").replace(/'s\b/g, "").replace(/(?<=[A-Za-z])'(?=[A-Za-z])/g, "");
  const out: Analysis = { text, terms: new Set(), keyTerms: new Set(), numbers: [], negated: false };
  const approx = APPROX.test(cleaned);
  const remainder = cleaned.replace(NUMBER, (whole: string, currency: string, digits: string, rawSuffix: string | undefined, offset: number) => {
    const suffix = (rawSuffix ?? "").toLowerCase();
    const scale = Object.hasOwn(MULTIPLIERS, suffix) ? MULTIPLIERS[suffix]! : 1;
    const value = Number(digits) * scale;
    const decimals = digits.includes(".") ? digits.split(".")[1]!.length : 0;
    const kind = currency ? "currency" : suffix === "%" || suffix === "percent" ? "percent"
      : !suffix && !decimals && digits.length === 4 && value >= 1500 && value <= 2200 ? "year" : "quantity";
    let unit = "";
    if (kind === "quantity") {
      const end = offset + whole.length;
      const following = /[\p{L}\p{N}]+/u.exec(cleaned.slice(end));
      if (following && following.index <= 1) {
        const word = following[0].toLowerCase();
        unit = STOP.has(word) || /^\p{N}/u.test(word) ? "" : stem(word);
      }
    }
    let tolerance = kind === "year" ? 0 : (10 ** -decimals * scale) / 2;
    if (approx && kind !== "year") tolerance = Math.max(tolerance, Math.abs(value) * 0.02);
    out.numbers.push({ value, kind, unit, tolerance });
    return " ";
  });
  for (const word of remainder.match(WORD) ?? []) {
    const lower = word.toLowerCase();
    if (NEGATIONS.has(lower)) { out.negated = !out.negated; continue; }
    if (STOP.has(lower) || lower.length < 2) continue;
    const stemmed = stem(lower);
    out.terms.add(stemmed);
    if (/^\p{Lu}/u.test(word)) out.keyTerms.add(stemmed);
  }
  return out;
}

export function splitSentences(text: string): string[] {
  const out: string[] = [];
  let start = 0;
  for (const m of text.matchAll(/([.!?;])(["'”’)]*)(\s+|$)/g)) {
    const end = m.index + m[0].length;
    if (m[1] === ".") {
      const last = text.slice(start, m.index).split(/[\s(]/).at(-1)!.toLowerCase();
      if (ABBREVIATIONS.has(last) || /^[a-z]$/.test(last)) continue;
      if (/^\p{Ll}/u.test(text.slice(end, end + 1))) continue;
    }
    const sentence = text.slice(start, end).trim();
    if (sentence) out.push(sentence);
    start = end;
  }
  const tail = text.slice(start).trim();
  if (tail) out.push(tail);
  return out;
}

/** Terms of `a` whose antonym is used in `b`. */
export function opposed(a: Set<string>, b: Set<string>): Set<string> {
  const found = new Set<string>();
  for (const [x, y] of ANTONYMS) for (const [p, q] of [[x, y], [y, x]] as const)
    if (a.has(p) && b.has(q) && !b.has(p) && !a.has(q)) found.add(p);
  return found;
}
