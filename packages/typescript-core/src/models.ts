/** Shared contracts. Records use the snake_case field names of /schemas because both SDKs store them. */
import { z } from "zod";
import { newId, nowIso, parseTime, sha256Hex, canonicalJson, type Json } from "./canonical.js";

export type Effect = "ALLOW" | "ASK" | "DENY" | "INDETERMINATE";
const SEVERITY: Record<Effect, number> = { ALLOW: 0, ASK: 1, DENY: 2, INDETERMINATE: 3 };
export const stricter = (a: Effect, b: Effect): Effect => (SEVERITY[a] >= SEVERITY[b] ? a : b);

export const RISKS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"] as const;
export type Risk = (typeof RISKS)[number];

const effect = z.string().transform((v) => v.toLowerCase()).pipe(z.enum(["allow", "ask", "deny"]));
const pattern = z.string().min(1);
const optional = <T extends z.ZodType>(t: T) => t.nullish().transform((v) => v ?? null);
const time = z.string().transform((v, ctx) => {
  try { return parseTime(v).toISOString(); } catch (e) { ctx.addIssue({ code: "custom", message: (e as Error).message }); return z.NEVER; }
});
const DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"] as const;
const clock = z.string().regex(/^(?:[01]\d|2[0-3]):[0-5]\d$|^24:00$/, "times must look like 09:30");

export const TimeWindowSchema = z.strictObject({
  days: optional(z.array(z.string().transform((d) => d.toLowerCase().slice(0, 3)).pipe(z.enum(DAYS))).min(1)),
  start: clock.default("00:00"),
  end: clock.default("24:00"),
  timezone: z.string().default("UTC").refine((tz) => {
    try { new Intl.DateTimeFormat("en", { timeZone: tz }); return true; } catch { return false; }
  }, "unknown timezone"),
});

const ruleShape = {
  effect,
  action: pattern.default("*"),
  resource: pattern.default("*"),
  user: optional(z.string()),
  agent: optional(z.string()),
  session: optional(z.string()),
  not_before: optional(time),
  expires_at: optional(time),
  time: optional(TimeWindowSchema),
  override: z.boolean().default(false),
  id: optional(z.string()),
  reason: optional(z.string()),
};
export const PolicyRuleSchema = z.strictObject(ruleShape);
export type PolicyRule = z.output<typeof PolicyRuleSchema>;
export type PolicyRuleInput = z.input<typeof PolicyRuleSchema>;

export const LEVELS = ["organization", "user", "agent", "tool", "session"] as const;
export type Level = (typeof LEVELS)[number];

const policyObject = z.strictObject({
  id: z.string().default(""),
  description: optional(z.string()),
  level: optional(z.enum(LEVELS)),
  user: optional(z.string()),
  agent: optional(z.string()),
  session: optional(z.string()),
  default: optional(effect),
  permissions: z.record(z.string(), z.union([effect, PolicyRuleSchema])).default({}),
  rules: z.array(PolicyRuleSchema).default([]),
  require_approval_at: optional(z.string().transform((v) => v.toUpperCase()).pipe(z.enum(RISKS))),
});
export type PolicyInput = z.input<typeof policyObject>;
export interface Policy extends Omit<z.output<typeof policyObject>, "level"> { level: Level }

export const PolicySchema = policyObject.transform((p, ctx): Policy => {
  const level = p.level ?? (p.session ? "session" : p.agent ? "agent" : p.user ? "user" : "organization");
  if ((level === "user" || level === "agent" || level === "session") && !p[level])
    ctx.addIssue({ code: "custom", message: `a ${level}-level policy needs a '${level}'` });
  const policy = { ...p, level, id: p.id || `${level}:${p.session || p.agent || p.user || "default"}` };
  if (level !== "organization" && compileRules(policy).some((r) => r.override))
    ctx.addIssue({ code: "custom", message: "override is only allowed in organization-level policies" });
  return policy;
});

export function compileRules(policy: Policy): PolicyRule[] {
  const out = Object.entries(policy.permissions).map(([action, value]): PolicyRule =>
    typeof value === "string" ? PolicyRuleSchema.parse({ effect: value, action, id: action }) : { ...value, action, id: value.id ?? action });
  return [...out, ...policy.rules.map((r, i) => (r.id ? r : { ...r, id: `rule[${i}]` }))];
}

export interface GovernanceRequest {
  request_id: string; execution_id: string; trace_id: string;
  agent_id: string; user_id: string | null; session_id: string | null;
  tool: string; action: string; resource: string;
  args_preview: Json; args_digest: string; resource_version: string | null;
  purpose: string | null; purpose_source: string; consequence: string | null;
  reversible: boolean | null; data_shared: string[] | null; context: Record<string, Json>;
}
export function governanceRequest(input: Partial<GovernanceRequest> & { action: string }): GovernanceRequest {
  return {
    request_id: newId("req"), execution_id: "", trace_id: "", agent_id: "default", user_id: null, session_id: null, tool: "",
    resource: "unspecified", args_preview: null, args_digest: "", resource_version: null, purpose: null, purpose_source: "agent",
    consequence: null, reversible: null, data_shared: null, context: {}, ...input,
  };
}
/** Digest of everything a one-time approval is tied to. */
export const bindingOf = (r: GovernanceRequest): string => sha256Hex(canonicalJson({
  agent_id: r.agent_id, user_id: r.user_id, session_id: r.session_id, action: r.action, resource: r.resource,
  args_digest: r.args_digest, resource_version: r.resource_version,
}));

export interface Decision {
  effect: Effect; reason: string; risk: Risk; matched: string[]; policy_version: string | null; grant_id: string | null; source: string;
}

const nullableString = z.string().nullable().default(null);
export const ApprovalRequestSchema = z.object({
  id: z.string(), status: z.enum(["pending", "approved", "denied", "expired", "cancelled"]).default("pending"),
  execution_id: z.string(), trace_id: z.string(), agent_id: z.string(), agent_name: nullableString,
  user_id: nullableString, session_id: nullableString, tool: z.string().default(""), action: z.string(),
  resource: z.string(), resource_digest: z.string(), args_preview: z.json().default(null),
  purpose: nullableString, purpose_source: z.string().default("agent"), consequence: nullableString,
  reversible: z.boolean().nullable().default(null), data_shared: z.array(z.string()).nullable().default(null),
  risk: z.enum(RISKS), reason: z.string(), policy_version: nullableString, binding: z.string(),
  created_at: z.string(), expires_at: z.string(), resolved_at: nullableString, resolved_by: nullableString,
  resolution_reason: nullableString, grant_id: nullableString,
});
/** Shown to a human. `args_preview` and `resource` are redacted. */
export type ApprovalRequest = z.output<typeof ApprovalRequestSchema>;

export const ConsentGrantSchema = z.object({
  id: z.string().default(() => newId("grant")), kind: z.enum(["once", "session", "duration", "persistent"]),
  status: z.enum(["active", "consumed", "revoked"]).default("active"), user_id: nullableString, agent_id: z.string(),
  session_id: nullableString, action: z.string(), resource_scope: z.string(), resource_digest: z.string().default(""),
  resource_match: z.enum(["exact", "pattern"]).default("exact"), purpose: nullableString,
  permissions: z.array(z.string()).default([]), request_id: nullableString, binding: nullableString, policy_version: nullableString,
  granted_by: z.string(), granted_at: z.string().default(() => nowIso()), expires_at: nullableString,
  revoked_at: nullableString, revoked_by: nullableString, consumed_at: nullableString,
});
export type ConsentGrant = z.output<typeof ConsentGrantSchema>;
export const grantState = (g: ConsentGrant, now = nowIso()): string =>
  g.status === "active" && g.expires_at && g.expires_at <= now ? "expired" : g.status;

export const ApprovalDecisionSchema = z.strictObject({
  approved: z.boolean(), scope: z.enum(["once", "session", "duration", "persistent"]).default("once"),
  duration_seconds: z.number().int().positive().nullish(), resource_scope: z.string().nullish(), reason: z.string().nullish(),
});
export type ApprovalDecision = z.input<typeof ApprovalDecisionSchema>;

/** Who is resolving or administering. A `user` may act only on their own requests and grants. */
export interface Principal { id: string; role?: "user" | "admin" }

export type EventType =
  | "AGENT_STARTED" | "AGENT_FINISHED" | "AGENT_FAILED" | "TOOL_REQUESTED" | "POLICY_EVALUATED" | "POLICY_CHANGED"
  | "CONSENT_REQUESTED" | "CONSENT_APPROVED" | "CONSENT_DENIED" | "CONSENT_EXPIRED" | "CONSENT_REVOKED"
  | "ACTION_ALLOWED" | "ACTION_BLOCKED" | "ACTION_EXECUTED" | "ACTION_FAILED" | "SOURCE_RETRIEVED" | "CLAIM_EXTRACTED"
  | "CLAIM_VERIFIED" | "EVIDENCE_GENERATED" | "EVIDENCE_FAILED" | "RECEIPT_CREATED" | "RECEIPT_FAILED" | "PLUGIN_ERROR" | "PLUGIN_EVENT";
export interface GovernanceEvent {
  id: string; type: EventType; timestamp: string; execution_id: string | null; trace_id: string | null; parent_id: string | null;
  agent_id: string | null; user_id: string | null; session_id: string | null; module: string; action: string | null;
  resource: string | null; decision: string | null; policy_version: string | null; outcome: string | null; metadata: Record<string, Json>;
}
export interface StoredEvent extends GovernanceEvent { seq: number; prev_hash: string; hash: string }

export type SourceType = "search_result" | "web_page" | "document" | "database" | "api_response" | "tool_result" | "mcp_response" | "agent_output";
export const SOURCE_TYPES: readonly SourceType[] = ["search_result", "web_page", "document", "database", "api_response", "tool_result", "mcp_response", "agent_output"];
export type Observation = "direct_observation" | "tool_output" | "model_interpretation" | "inference" | "externally_verified";
export interface EvidenceItem {
  id: string; execution_id: string | null; agent_id: string | null; user_id: string | null; source_type: SourceType; source_id: string;
  source_url: string | null; title: string | null; retrieved_at: string; content_hash: string; content_length: number;
  excerpt: string | null; excerpt_truncated: boolean; completeness: string; observation: Observation; captured_by: string;
  retrieval_method: string; provenance: string[]; metadata: Record<string, Json>;
}
export const CLAIM_STATUSES = ["SUPPORTED", "CONTRADICTED", "PARTIALLY_SUPPORTED", "INSUFFICIENT_EVIDENCE", "UNVERIFIABLE", "NOT_CHECKED"] as const;
export type ClaimStatus = (typeof CLAIM_STATUSES)[number];
export interface Excerpt { evidence_id: string; text: string }
/** Three separate questions; none of them is a probability that the claim is true. */
export interface Assessment {
  relevance: number; evidence_quality: "none" | "asserted" | "snippet" | "full_source"; method_strength: "none" | "weak" | "moderate" | "strong";
}
export interface Claim {
  claim_id: string; text: string; assessable: boolean; citations: string[]; status: ClaimStatus; evidence_ids: string[];
  supporting: Excerpt[]; contradicting: Excerpt[]; conflict: boolean; method: string | null; verified_at: string | null;
  assessment: Assessment; explanation: string; limitations: string[];
}
export const newClaim = (text: string, extra: Partial<Claim> = {}): Claim => ({
  claim_id: newId("claim"), text, assessable: true, citations: [], status: "NOT_CHECKED", evidence_ids: [], supporting: [], contradicting: [],
  conflict: false, method: null, verified_at: null, assessment: { relevance: 0, evidence_quality: "none", method_strength: "none" },
  explanation: "", limitations: [], ...extra,
});
export interface CitationCheck {
  url: string; valid_syntax: boolean; domain: string | null; retrieved_in_execution: boolean; evidence_id: string | null;
  network_checked: boolean; accessible: boolean | null; http_status: number | null; redirects: string[]; final_url: string | null;
  checked_at: string | null; content_matches_evidence: boolean | null; relevance: number | null; issue: string | null;
}
export interface ActionRecord {
  event_id: string; tool: string; action: string; resource: string; decision: string | null; outcome: string; at: string;
}
export interface ProvenanceGraph { nodes: Array<Record<string, Json>>; edges: Array<Record<string, Json>> }
export interface EvidenceReceipt {
  schema_version: string; receipt_id: string; execution_id: string; agent_id: string; user_id: string | null; generated_at: string;
  execution_status: string; output_hash: string | null; extraction_method: string; claims: Claim[]; sources: EvidenceItem[];
  citations: CitationCheck[]; actions: ActionRecord[]; provenance: ProvenanceGraph;
  summary: { total_claims: number; supported: number; partially_supported: number; contradicted: number; unverified: number };
  limitations: string[];
  integrity: {
    algorithm: string; canonicalization: string; receipt_hash: string; signature_algorithm: string | null; key_id: string | null; signature: string | null;
  };
}
/** What is and is not inside the governance boundary. */
export interface Coverage { protected: string[]; unprotected: string[]; notes: string[] }
export interface GovernedResult<T> {
  output: T; executionId: string; auditId: string; status: "completed" | "partial"; evidence: EvidenceItem[]; receipt: EvidenceReceipt | null;
  actions: ActionRecord[]; warnings: string[]; coverage: Coverage | null; modules: string[];
}
