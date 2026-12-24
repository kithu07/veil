/** Citation checks. Network access is opt-in; URLs come from model output and are treated as hostile. */
import { createHash } from "node:crypto";
import { lookup as dnsLookup } from "node:dns";
import http from "node:http";
import https from "node:https";
import { BlockList, isIP, type LookupFunction } from "node:net";
import { nowIso } from "../canonical.js";
import type { CitationCheck, Claim } from "../models.js";
import type { LiveEvidence } from "./evidence.js";
import { analyse } from "./text.js";

const [MAX_BYTES, MAX_REDIRECTS] = [2_000_000, 5];
export interface Fetched { status: number; finalUrl: string; redirects: string[]; hash: string; length: number }
export type Fetcher = (url: string) => Promise<Fetched>;

export function checkSyntax(url: string): CitationCheck {
  let domain: string | null = null;
  try {
    const u = new URL(url);
    if (/^https?:$/.test(u.protocol) && /^https?:\/\//i.test(url) && !/\s/.test(url) && (u.hostname.includes(".") || u.hostname === "localhost")) domain = u.hostname.toLowerCase();
  } catch { /* invalid */ }
  return {
    url, valid_syntax: domain !== null, domain, retrieved_in_execution: false, evidence_id: null, network_checked: false, accessible: null, http_status: null,
    redirects: [], final_url: null, checked_at: null, content_matches_evidence: null, relevance: null, issue: domain ? null : "not a valid http(s) URL",
  };
}

const blocked = new BlockList();
for (const [net, bits] of [["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24],
  ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 3]] as const) blocked.addSubnet(net, bits, "ipv4");
const globalV6 = new BlockList();
globalV6.addSubnet("2000::", 3, "ipv6");
for (const [net, bits] of [["2001:db8::", 32], ["2001::", 23], ["2002::", 16], ["3fff::", 20]] as const) blocked.addSubnet(net, bits, "ipv6");

export function isPublicAddress(address: string): boolean {
  const family = isIP(address);
  if (family === 4) return !blocked.check(address, "ipv4");
  return family === 6 && globalV6.check(address, "ipv6") && !blocked.check(address, "ipv6"); // mapped IPv4 is outside 2000::/3
}

/** Used by the socket itself, so the address that was checked is the address that is connected to. */
const publicLookup: LookupFunction = (hostname, options, callback) => {
  dnsLookup(hostname, { ...options, all: true }, (error, addresses) => {
    if (error) return callback(error, "", 0);
    if (!addresses.length || !addresses.every((a) => isPublicAddress(a.address))) return callback(new Error("the address is not public"), "", 0);
    if ((options as { all?: boolean }).all) (callback as unknown as (e: null, a: typeof addresses) => void)(null, addresses);
    else callback(null, addresses[0]!.address, addresses[0]!.family);
  });
};

/** GET without credentials or cookies, public addresses only, re-checked on every redirect. */
export async function fetchPublic(url: string, timeoutMs = 8000): Promise<Fetched> {
  const redirects: string[] = [];
  for (let i = 0; i <= MAX_REDIRECTS; i++) {
    const target = new URL(url);
    if (!/^https?:$/.test(target.protocol)) throw new Error("unsupported redirect target");
    const literal = target.hostname.replace(/^\[|\]$/g, "");
    if (isIP(literal) && !isPublicAddress(literal)) throw new Error("the address is not public"); // literals skip lookup
    target.username = target.password = "";
    const got = await new Promise<{ status: number; location?: string; hash: string; length: number }>((resolve, reject) => {
      const request = (target.protocol === "https:" ? https : http).get(target, {
        lookup: publicLookup, signal: AbortSignal.timeout(timeoutMs), agent: false, headers: { "User-Agent": "governance-os citation-check", "Accept-Encoding": "identity" },
      }, (response) => {
        const hash = createHash("sha256");
        let length = 0;
        const done = () => resolve({ status: response.statusCode ?? 0, location: response.headers.location, hash: hash.digest("hex"), length });
        response.on("data", (chunk: Buffer) => {
          const part = chunk.subarray(0, MAX_BYTES - length);
          hash.update(part);
          length += part.length;
          if (length >= MAX_BYTES) { response.removeAllListeners("end"); done(); response.destroy(); }
        }).on("end", done).on("error", reject);
      });
      request.on("error", reject);
    });
    if ([301, 302, 303, 307, 308].includes(got.status) && got.location) { url = new URL(got.location, url).href; redirects.push(url); continue; }
    return { status: got.status, finalUrl: url, redirects, hash: got.hash, length: got.length };
  }
  throw new Error("too many redirects");
}

export async function checkCitations(urls: string[], claims: Claim[], evidence: LiveEvidence[], fetcher: Fetcher | null): Promise<CitationCheck[]> {
  const byUrl = new Map(evidence.filter((e) => e.item.source_url).map((e) => [e.item.source_url!, e]));
  return Promise.all(urls.map(async (url) => {
    const check = checkSyntax(url);
    const live = byUrl.get(url);
    check.retrieved_in_execution = live !== undefined;
    if (live) {
      check.evidence_id = live.item.id;
      const terms = analyse(live.text).terms;
      const scores = claims.filter((c) => c.citations.includes(url)).map((c) => [...analyse(c.text).terms]).filter((t) => t.length).map((t) => t.filter((x) => terms.has(x)).length / t.length);
      if (scores.length) {
        const top = Math.max(...scores);
        check.relevance = Math.round(top * 1e4) / 1e4;
        if (top < 0.5) check.issue = "the source was retrieved but does not appear to discuss the claim citing it";
      }
    } else if (check.valid_syntax) check.issue = "never retrieved during this execution, so it may be invented";
    if (fetcher && check.valid_syntax) {
      Object.assign(check, { network_checked: true, checked_at: nowIso() });
      try {
        const got = await fetcher(url);
        const ok = got.status >= 200 && got.status < 300 && got.length > 0;
        Object.assign(check, { accessible: ok, http_status: got.status, redirects: got.redirects, final_url: got.finalUrl });
        if (live) check.content_matches_evidence = got.hash === live.item.content_hash;
        if (!ok) check.issue = `the source responded with HTTP ${got.status}`;
      } catch (e) { Object.assign(check, { accessible: false, issue: `the source could not be reached (${(e as Error).message})` }); }
    }
    return check;
  }));
}
