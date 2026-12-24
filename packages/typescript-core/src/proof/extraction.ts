/** Heuristic claim extraction. Results are potentially incomplete and are labelled that way. */
import { DEFAULTS } from "../canonical.js";
import { newClaim, type Claim } from "../models.js";
import { analyse, splitSentences } from "./text.js";

export interface ClaimExtractor { readonly name: string; extract(text: string): Claim[] | Promise<Claim[]> }

const REFERENCE = /^\s*(?:[-*]\s*)?\[([0-9A-Za-z]{1,6})\]:?\s+.*?(https?:\/\/[^\s)>\]]+)[^\n]*$/gm;
const URLS = /<?(https?:\/\/[^\s<>\]"']+)>?/g;
const BULLET = /^\s*(?:[-*•+]|[0-9]{1,3}[.)])\s+/;
const count = (s: string, c: string) => s.split(c).length - 1;
const unique = <T>(v: T[]): T[] => [...new Set(v)];

function trimUrl(url: string): string {
  url = url.replace(/[.,;:!?]+$/, "");
  return url.endsWith(")") && count(url, "(") < count(url, ")") ? url.slice(0, -1) : url;
}
export const findUrls = (text: string): string[] => unique([...text.replaceAll("](", "] (").matchAll(URLS)].map((m) => trimUrl(m[1]!)));

export class HeuristicExtractor implements ClaimExtractor {
  readonly name = "heuristic-v1";

  extract(input: string): Claim[] {
    let text = input.replace(/```[\s\S]*?(?:```|$)/g, "\n\n");
    const refs = new Map([...text.matchAll(REFERENCE)].map((m) => [m[1]!, trimUrl(m[2]!)]));
    text = text.replace(REFERENCE, "");
    const blocks = [""];
    for (const line of text.split("\n")) {
      if (!line.trim() || /^\s*(?:#{1,6}\s|[-=*_|\s:]{3,}$)/.test(line)) blocks.push("");
      else if (BULLET.test(line)) blocks.push(line.replace(BULLET, ""));
      else blocks[blocks.length - 1] = `${blocks.at(-1)} ${line.trim()}`.trim();
    }
    const claims: Claim[] = [];
    for (const sentence of blocks.flatMap(splitSentences)) {
      const [clean, citations] = this.#citations(sentence, refs);
      if (!/[\p{L}\p{N}]/u.test(clean)) {
        const last = claims.at(-1); // a citation after the full stop belongs to the sentence before
        if (citations.length && last) last.citations = unique([...last.citations, ...citations]);
        continue;
      }
      const lower = clean.toLowerCase();
      if (/[?:]$/.test(clean) || DEFAULTS.non_claim_prefixes.some((p) => lower.startsWith(p))) continue;
      const found = analyse(clean);
      if (found.terms.size + found.numbers.length < 2) continue;
      claims.push(newClaim(clean, { citations, assessable: !DEFAULTS.opinion_markers.some((m) => lower.includes(m)) }));
    }
    return claims;
  }

  #citations(sentence: string, refs: Map<string, string>): [string, string[]] {
    const found: string[] = [];
    const text = sentence
      .replace(/\[([^\]\n]+)\]\((https?:\/\/[^\s)]+)\)/g, (_, label: string, url: string) => { found.push(trimUrl(url)); return label; })
      .replace(URLS, (_, raw: string) => { const url = trimUrl(raw); found.push(url); return raw.slice(url.length); })
      .replace(/\[([0-9A-Za-z]{1,6})\]/g, (whole, key: string) => {
        if (refs.has(key)) { found.push(refs.get(key)!); return ""; }
        return /^[0-9]+$/.test(key) ? "" : whole;
      })
      .replace(/\(\s*(?:source|see|via)?:?\s*\)/gi, "").replace(/\*\*|__|`/g, "").replace(/\s+/g, " ").replace(/\s+([.,;!?])/g, "$1").trim();
    return [text, unique(found)];
  }
}
