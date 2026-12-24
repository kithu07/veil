/** Turns what a tool actually returned into evidence items. */
import { isPlain, newId, nowIso, sha256Hex, toJson, type Json } from "../canonical.js";
import type { EvidenceItem, Observation, SourceType } from "../models.js";
import type { Redactor } from "../redaction.js";

export const MAX_ITEMS = 100;
const MAX_TEXT = 500_000;

/** One observed source. `text` is held in memory for the execution; what is stored is configurable. */
export interface Capture {
  sourceType: SourceType; sourceId: string; text: string; sourceUrl?: string | null; title?: string | null;
  completeness?: "full" | "snippet" | "partial"; observation?: Observation; metadata?: Record<string, Json>;
}
export interface LiveEvidence { item: EvidenceItem; text: string }
export interface CallInfo { tool: string; action: string; resource: string; sourceType?: SourceType }
export type EvidenceMapper = (result: unknown, call: CallInfo) => Capture | Capture[] | null | undefined;
export interface EvidenceConfig { store?: "excerpt" | "none"; maxExcerpt?: number; retentionDays?: number }

type Rec = Record<string, Json>;
const first = (d: Rec, ...names: string[]): Json | undefined => names.map((n) => d[n]).find((v) => v !== undefined && v !== null && v !== "");

function fromRecord(d: Rec, kindHint: SourceType): Capture | null {
  const url = first(d, "url", "href", "link", "source_url");
  const source = url ?? first(d, "path", "source", "document_id", "uri");
  const body = first(d, "content", "text", "body", "page_content");
  const text = body ?? first(d, "snippet", "summary", "description");
  if (typeof source !== "string" || typeof text !== "string") return null;
  const web = typeof url === "string" && /^https?:\/\//.test(url);
  const title = first(d, "title", "name");
  return {
    sourceType: !body ? "search_result" : kindHint !== "tool_result" ? kindHint : web ? "web_page" : "document",
    sourceId: source, text, sourceUrl: web ? (url as string) : null, title: typeof title === "string" ? title : null,
    completeness: body ? "full" : "snippet", observation: body ? "direct_observation" : "tool_output",
  };
}

/** Recognises records with a url/path and content; anything else becomes one tool result. */
export function defaultMapper(result: unknown, call: CallInfo): Capture[] {
  const hint = call.sourceType ?? "tool_result";
  const data = toJson(result);
  if (data === null) return [];
  let records: Json[] | null = Array.isArray(data) ? data : null;
  if (data && typeof data === "object" && !Array.isArray(data)) records = (["results", "documents", "items"].map((k) => data[k]).find(Array.isArray) as Json[] | undefined) ?? [data];
  if (records?.length && records.every((r) => r && typeof r === "object" && !Array.isArray(r))) {
    const found = records.map((r) => fromRecord(r as Rec, hint));
    if (found.every((f) => f !== null)) return found;
  }
  return [{
    sourceType: hint, sourceId: call.resource !== "unspecified" ? call.resource : `tool:${call.tool}`,
    text: typeof data === "string" ? data : JSON.stringify(data), observation: hint === "tool_result" ? "tool_output" : "direct_observation",
  }];
}

const strings = (v: Json): string[] => typeof v === "string" ? [v] : Array.isArray(v) ? v.flatMap(strings) : v && typeof v === "object" ? Object.values(v).flatMap(strings) : [];

/** True if the tool mostly returned what the agent passed in, which is not independent evidence. */
export function echoesInput(text: string, args: Json): boolean {
  const squash = (s: string) => s.split(/\s+/).filter(Boolean).join(" ");
  const body = squash(text);
  return body.length >= 20 && strings(args).map(squash).some((s) => s.length >= 40 && (body.includes(s) || s.includes(body)));
}

export function toLive(c: Capture, options: {
  config: EvidenceConfig; redactor: Redactor;
  identity?: Partial<Pick<EvidenceItem, "execution_id" | "agent_id" | "user_id" | "captured_by" | "retrieval_method" | "provenance">>;
}): LiveEvidence {
  const { config, redactor } = options;
  const max = config.maxExcerpt ?? 2000;
  const text = String(c.text);
  const metadata = redactor.value(c.metadata ?? {}) as Record<string, Json>;
  if (text.length > MAX_TEXT) metadata.analysed_chars = MAX_TEXT;
  return {
    text: text.slice(0, MAX_TEXT),
    item: {
      id: newId("evd"), execution_id: null, agent_id: null, user_id: null, source_type: c.sourceType, source_id: redactor.text(c.sourceId),
      source_url: c.sourceUrl ? redactor.text(c.sourceUrl) : null, title: c.title ?? null, retrieved_at: nowIso(), content_hash: sha256Hex(text),
      content_length: text.length, excerpt: (config.store ?? "excerpt") === "excerpt" ? redactor.text(text.slice(0, max + 200)).slice(0, max) : null,
      excerpt_truncated: text.length > max, completeness: c.completeness ?? "full", observation: c.observation ?? "tool_output",
      captured_by: "runtime", retrieval_method: "", provenance: [], metadata, ...options.identity,
    },
  };
}
export { isPlain };
