/** Consent lifecycle: requests, human resolution, scoped grants, single-use approvals, revocation. */
import { newId, normalizeResource, nowIso } from "./canonical.js";
import { ApprovalInvalid, AuthorizationError, ConsentStateError, IntegrityError, NotFoundError } from "./errors.js";
import {
  ApprovalDecisionSchema, ApprovalRequestSchema, ConsentGrantSchema, bindingOf, grantState, type ApprovalDecision, type ApprovalRequest,
  type ConsentGrant, type Decision, type EventType, type GovernanceEvent, type GovernanceRequest, type Principal,
} from "./models.js";
import { globMatch } from "./policy.js";
import type { Redactor } from "./redaction.js";
import { constantTimeEqual, type Keyring } from "./security.js";
import type { Storage } from "./storage.js";

type Subject = { agent_id: string; user_id: string | null; session_id: string | null; action: string };

/** All mutations run in a write transaction together with the event that describes them. */
export class ConsentEngine {
  constructor(private readonly storage: Storage, private readonly keyring: Keyring, private readonly redactor: Redactor,
    readonly requestTtlMs: number, readonly approvalTtlMs: number) {}

  saveGrant(grant: ConsentGrant): void {
    const raw = JSON.stringify(grant);
    this.storage.putGrant(grant, raw, this.keyring.mac("grant", raw));
  }
  #event(type: EventType, s: Subject & { execution_id?: string; trace_id?: string }, resource: string, extra: Partial<GovernanceEvent>): void {
    this.storage.appendEvent({
      id: newId("evt"), type, timestamp: nowIso(), execution_id: s.execution_id ?? null, trace_id: s.trace_id ?? null, parent_id: null,
      agent_id: s.agent_id, user_id: s.user_id, session_id: s.session_id, module: "consent", action: s.action, resource,
      decision: null, policy_version: null, outcome: null, metadata: {}, ...extra,
    });
  }

  createRequest(req: GovernanceRequest, decision: Decision, agentName: string | null): ApprovalRequest {
    const binding = bindingOf(req);
    return this.storage.transaction(() => {
      for (const row of this.storage.listRequests({ status: "pending", binding })) {
        const waiting = ApprovalRequestSchema.parse(row);
        if (waiting.expires_at > nowIso()) return waiting; // a retry joins the request already waiting
      }
      const approval = ApprovalRequestSchema.parse({
        ...req, id: newId("apr"), agent_name: agentName, resource: this.redactor.text(req.resource),
        resource_digest: this.keyring.mac("resource", req.resource), risk: decision.risk, reason: decision.reason,
        policy_version: decision.policy_version, binding, created_at: nowIso(), expires_at: nowIso(this.requestTtlMs),
      });
      this.storage.putRequest(approval);
      this.#event("CONSENT_REQUESTED", approval, approval.resource, {
        decision: "ASK", policy_version: decision.policy_version, metadata: { request_id: approval.id, risk: approval.risk } });
      return approval;
    });
  }
  #read(id: string): ApprovalRequest {
    const row = this.storage.getRequest(id);
    if (!row) throw new NotFoundError(`no approval request ${id}`);
    return ApprovalRequestSchema.parse(row);
  }
  getRequest(id: string): ApprovalRequest {
    const request = this.#read(id);
    if (request.status !== "pending" || request.expires_at > nowIso()) return request;
    this.#close(id, "expired", "no answer in time");
    return this.#read(id);
  }
  #close(id: string, status: "expired" | "cancelled", reason: string): void {
    this.storage.transaction(() => {
      const request = this.#read(id);
      if (request.status !== "pending") return;
      this.storage.putRequest({ ...request, status, resolved_at: nowIso(), resolved_by: "system", resolution_reason: reason });
      this.#event("CONSENT_EXPIRED", request, request.resource, { outcome: status, metadata: { request_id: id, by: "system" } });
    });
  }
  cancel(id: string, reason: string): void { this.#close(id, "cancelled", reason); }

  static #authorize(principal: Principal, userId: string | null): void {
    if (principal.role !== "admin" && (userId === null || principal.id !== userId))
      throw new AuthorizationError("only the affected user or an administrator can do this");
  }

  resolve(id: string, input: ApprovalDecision, principal: Principal): { request: ApprovalRequest; grant: ConsentGrant | null; token: string | null } {
    const parsed = ApprovalDecisionSchema.safeParse(input);
    if (!parsed.success) throw new ConsentStateError("the approval decision is not valid");
    const decision = parsed.data;
    this.getRequest(id); // applies expiry
    return this.storage.transaction(() => {
      const request = this.#read(id);
      ConsentEngine.#authorize(principal, request.user_id);
      if (request.status !== "pending") throw new ConsentStateError(`request ${id} is already ${request.status}`);
      let grant: ConsentGrant | null = null;
      if (decision.approved) {
        const kind = decision.scope;
        if (kind === "duration" && !decision.duration_seconds) throw new ConsentStateError("a duration approval needs duration_seconds");
        if (kind === "session" && !request.session_id) throw new ConsentStateError("this request has no session, so it cannot be approved for one");
        const scope = normalizeResource(decision.resource_scope || request.resource);
        if (kind === "once" && scope !== request.resource) throw new ConsentStateError("a one-time approval always covers exactly the requested resource");
        if (scope !== request.resource && !globMatch(scope, request.resource)) throw new ConsentStateError("resource_scope does not include the requested resource");
        const ttl = kind === "once" ? this.approvalTtlMs : decision.duration_seconds ? decision.duration_seconds * 1000 : null;
        grant = ConsentGrantSchema.parse({
          kind, user_id: request.user_id, agent_id: request.agent_id, session_id: kind === "session" || kind === "once" ? request.session_id : null,
          action: request.action, resource_scope: scope, resource_digest: request.resource_digest,
          resource_match: scope === request.resource ? "exact" : "pattern", purpose: request.purpose, permissions: [request.action],
          request_id: request.id, binding: kind === "once" ? request.binding : null, policy_version: request.policy_version,
          granted_by: principal.id, expires_at: ttl ? nowIso(ttl) : null,
        });
        this.saveGrant(grant);
      }
      const resolved: ApprovalRequest = {
        ...request, status: grant ? "approved" : "denied", resolved_at: nowIso(), resolved_by: principal.id,
        resolution_reason: decision.reason ?? null, grant_id: grant?.id ?? null };
      this.storage.putRequest(resolved);
      this.#event(grant ? "CONSENT_APPROVED" : "CONSENT_DENIED", resolved, resolved.resource, {
        outcome: resolved.status, policy_version: request.policy_version,
        metadata: { request_id: id, by: principal.id, ...(grant ? { grant_id: grant.id, kind: grant.kind } : {}) } });
      return { request: resolved, grant, token: grant?.kind === "once" ? this.tokenFor(grant) : null };
    });
  }

  tokenFor(g: ConsentGrant): string { return `gosa_${g.id}_${this.keyring.mac("approval-token", `${g.id}|${g.binding}|${g.expires_at}`)}`; }

  /** Rows whose integrity check fails are treated as if they did not exist. */
  grants(filters: { id?: string; agent_id?: string; action?: string; user_id?: string; status?: string } = {}): ConsentGrant[] {
    return this.storage.grantRows(filters).filter((r) => this.keyring.check("grant", r.body, r.mac)).map((r) => ConsentGrantSchema.parse(JSON.parse(r.body)));
  }

  /** Find consent for exactly this request and consume it if single-use. Call inside the gate transaction. */
  useGrant(req: GovernanceRequest, options: { token?: string | null; requestId?: string | null } = {}): ConsentGrant | null {
    const [now, binding] = [nowIso(), bindingOf(req)];
    let candidates: ConsentGrant[];
    if (options.token !== undefined && options.token !== null) {
      const token = options.token;
      candidates = this.grants({ id: token.split("_").slice(1, 3).join("_") }).filter((g) => constantTimeEqual(this.tokenFor(g), token));
      const found = candidates[0];
      if (!found) throw new ApprovalInvalid("the approval token is not valid");
      if (grantState(found, now) !== "active") throw new ApprovalInvalid(`the approval has been ${grantState(found, now)}`);
      if (found.binding !== binding) throw new ApprovalInvalid("the approval was given for a different action, resource, user or arguments");
    } else candidates = this.grants({ agent_id: req.agent_id, action: req.action, status: "active" });
    const rank = (g: ConsentGrant) => (g.kind !== "once" ? 1 : g.request_id === options.requestId ? 0 : 2);
    for (const g of candidates.sort((a, b) => rank(a) - rank(b))) {
      if (grantState(g, now) !== "active" || g.agent_id !== req.agent_id || g.user_id !== req.user_id || g.action !== req.action) continue;
      if (g.session_id !== null && g.session_id !== req.session_id) continue;
      if (g.kind === "once") {
        if (g.binding !== binding) continue;
        this.saveGrant({ ...g, status: "consumed", consumed_at: now });
        return g;
      }
      if (g.resource_match === "pattern" ? globMatch(g.resource_scope, req.resource) : this.keyring.check("resource", req.resource, g.resource_digest)) return g;
    }
    return null;
  }

  revoke(id: string, principal: Principal): ConsentGrant {
    return this.storage.transaction(() => {
      if (!this.storage.grantRows({ id }).length) throw new NotFoundError(`no consent grant ${id}`);
      const grant = this.grants({ id })[0];
      if (!grant) throw new IntegrityError(`grant ${id} fails its integrity check and is already ignored`);
      ConsentEngine.#authorize(principal, grant.user_id);
      if (grant.status !== "active") throw new ConsentStateError(`grant ${id} is already ${grant.status}`);
      const revoked: ConsentGrant = { ...grant, status: "revoked", revoked_at: nowIso(), revoked_by: principal.id };
      this.saveGrant(revoked);
      this.#event("CONSENT_REVOKED", revoked, revoked.resource_scope, { outcome: "revoked", metadata: { grant_id: id, by: principal.id } });
      return revoked;
    });
  }
  isRevoked(id: string): boolean { return (this.grants({ id })[0]?.status ?? "revoked") === "revoked"; }
}
