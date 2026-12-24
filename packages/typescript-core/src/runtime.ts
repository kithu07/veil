/** The orchestrator. Every wrapper and adapter goes through `Governance.execute`. */
import { AsyncLocalStorage } from "node:async_hooks";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { protect, protectTool, type ProtectOptions, type ProtectedAgent, type ToolOptions } from "./agents.js";
import { DEFAULTS, canonicalJson, isPlain, newId, normalizeResource, nowIso, sha256Hex, snapshot, toJson, type Json } from "./canonical.js";
import { ConsentEngine } from "./consent.js";
import {
  ActionDenied, ApprovalInvalid, AuthorizationError, ConfigurationError, ConsentDenied, ConsentExpired, ConsentRequired, ConsentStateError, ContextLost,
  DuplicateExecution, GovernanceBlocked, GovernanceError, GovernanceUnavailable, NotFoundError, PolicyIndeterminate, RecordingError, StorageError, ToolTimeout, type BlockedClass,
} from "./errors.js";
import {
  CLAIM_STATUSES, SOURCE_TYPES, governanceRequest, newClaim, stricter, type ActionRecord, type ApprovalDecision, type ApprovalRequest, type Claim, type ClaimStatus,
  type ConsentGrant, type Coverage, type Decision, type Effect, type EventType, type EvidenceItem, type EvidenceReceipt, type GovernanceEvent, type GovernanceRequest,
  type GovernedResult, type Policy, type PolicyInput, type Principal, type ProvenanceGraph, type SourceType, type StoredEvent,
} from "./models.js";
import { PluginRegistry, type Capability, type GovernancePlugin, type PluginManifest, type RegisteredPlugin } from "./plugins.js";
import { PolicyEngine, RiskEngine, parsePolicy, policyJson } from "./policy.js";
import { checkCitations, fetchPublic, type Fetcher } from "./proof/citations.js";
import { MAX_ITEMS, defaultMapper, echoesInput, toLive, type Capture, type EvidenceConfig, type EvidenceMapper, type LiveEvidence } from "./proof/evidence.js";
import { HeuristicExtractor, findUrls, type ClaimExtractor } from "./proof/extraction.js";
import { seal, summarise } from "./proof/receipts.js";
import { LexicalVerifier, type ClaimVerifier } from "./proof/verification.js";
import { Redactor } from "./redaction.js";
import { Keyring } from "./security.js";
import { SQLiteStorage, type Storage } from "./storage.js";

type Fn = (...args: any[]) => unknown;
export type ApprovalAnswer = boolean | ApprovalDecision | null | undefined;
export type ApprovalHandler = (request: ApprovalRequest) => ApprovalAnswer | Promise<ApprovalAnswer>;

/** One agent run (or one standalone tool call) and what was observed during it. */
export class ExecutionContext {
  readonly executionId = newId("exec");
  readonly traceId = newId("trace");
  readonly startedAt = nowIso();
  readonly evidence: LiveEvidence[] = [];
  readonly actions: ActionRecord[] = [];
  readonly warnings: string[] = [];
  readonly gaps: string[] = [];
  started = false;
  rootEvent: string | null = null;
  constructor(readonly agentId: string, readonly userId: string | null = null, readonly sessionId: string | null = null, readonly purpose: string | null = null) {}
  warn(message: string): void { if (!this.warnings.includes(message)) this.warnings.push(message); }
}
export const contexts = new AsyncLocalStorage<ExecutionContext>();
export const currentExecution = (): ExecutionContext | null => contexts.getStore() ?? null;

/** How one tool operation maps onto governance. */
export interface ToolSpec {
  tool: string;
  action: string;
  /** A template such as "file:{path}" over the tool's object argument, or a function of its arguments. */
  resource?: string | Fn;
  resourceVersion?: Fn;
  purpose?: string;
  consequence?: string;
  reversible?: boolean;
  dataShared?: string[];
  evidence?: boolean | EvidenceMapper;
  sourceType?: SourceType;
  timeoutMs?: number;
  idempotencyKey?: Fn;
  context?: (...args: any[]) => Record<string, Json>;
  /** Tool-level rules, applied to this wrapper only. */
  policy?: Policy | null;
}
export interface GovernanceOptions {
  modules?: Array<"consent" | "proof">;
  /** "local" keeps a SQLite file in dataDir; "memory" keeps nothing. */
  mode?: "local" | "memory";
  dataDir?: string;
  storage?: Storage;
  policy?: PolicyInput | PolicyInput[];
  userId?: string;
  sessionId?: string;
  onAsk?: "wait" | "throw";
  approvalHandler?: ApprovalHandler;
  approvalTimeoutMs?: number;
  approvalValidityMs?: number;
  riskRules?: Array<{ pattern: string; level: string }>;
  evidence?: EvidenceConfig;
  extractor?: ClaimExtractor;
  verifier?: ClaimVerifier;
  checkLinks?: boolean;
  /** Replaces the built-in fetcher used when checkLinks is on. */
  fetcher?: Fetcher;
  signReceipts?: boolean;
  redactPatterns?: Array<string | RegExp>;
  /** Receives operational messages. Defaults to console.warn. */
  log?: (message: string) => void;
}
export interface Identity { agentId?: string; userId?: string; sessionId?: string }
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const errorName = (e: unknown): string => (e instanceof Error ? e.constructor.name : typeof e);
const messageOf = (e: unknown): string => (e instanceof Error ? e.message : String(e));

/** Middleware registration. `beforeExecution` can only make a decision stricter. */
export class Hooks {
  readonly before: Array<(r: GovernanceRequest) => unknown> = [];
  readonly after: Array<(info: Record<string, Json>, result: unknown) => unknown> = [];
  readonly error: Array<(r: GovernanceRequest, error: unknown) => unknown> = [];
  readonly approval: Array<(r: ApprovalRequest) => unknown> = [];
  readonly evidence: Array<(info: Record<string, Json>, result: unknown) => Capture[] | null | undefined | Promise<Capture[] | null | undefined>> = [];
  readonly receipt: Array<(r: EvidenceReceipt) => unknown> = [];
  beforeExecution(fn: (r: GovernanceRequest) => { effect: Effect; reason?: string } | null | undefined | Promise<{ effect: Effect; reason?: string } | null | undefined>): void { this.before.push(fn); }
  afterExecution(fn: Hooks["after"][number]): void { this.after.push(fn); }
  onError(fn: Hooks["error"][number]): void { this.error.push(fn); }
  onApprovalRequested(fn: Hooks["approval"][number]): void { this.approval.push(fn); }
  collectEvidence(fn: Hooks["evidence"][number]): void { this.evidence.push(fn); }
  onReceipt(fn: Hooks["receipt"][number]): void { this.receipt.push(fn); }
}

class Call {
  extra: [Effect, string] = ["ALLOW", ""];
  decision: Decision | null = null;
  requestId: string | null = null;
  grant: ConsentGrant | null = null;
  key: string | null = null;
  lastEvent: string | null = null;
  problem: string | null = null;
  readonly args: unknown[];
  readonly named: Json;
  readonly req: GovernanceRequest;

  constructor(readonly gov: Governance, readonly spec: ToolSpec, args: unknown[], readonly ctx: ExecutionContext, readonly standalone: boolean, readonly token: string | null) {
    this.args = args.map(snapshot);
    let [resource, preview, digest, version, context]: [string, Json, string, string | null, Record<string, Json>] = ["unspecified", null, "", null, {}];
    let named: Json = null;
    try {
      named = toJson(this.args.length === 1 && isPlain(this.args[0]) ? this.args[0] : Object.fromEntries(this.args.map((a, i) => [`arg${i}`, a])));
      digest = gov.keyring.mac("args", canonicalJson(named));
      preview = gov.redactor.preview(named);
      if (typeof spec.resource === "function") resource = String(spec.resource(...this.args));
      else if (spec.resource) resource = spec.resource.replace(/\{(\w+)\}/g, (_, k: string) => {
        const v = (named as Record<string, Json>)[k];
        if (v === undefined || v === null || typeof v === "object") throw new Error("missing template value");
        return String(v);
      });
      resource = normalizeResource(resource);
      version = this.#version();
      if (spec.context) context = spec.context(...this.args);
      const key = spec.idempotencyKey?.(...this.args);
      if (key !== undefined && key !== null) this.key = sha256Hex(canonicalJson([ctx.agentId, ctx.userId, spec.action, toJson(key)]));
    } catch (e) { this.problem = `the request could not be described safely (${errorName(e)})`; }
    this.named = named;
    const purpose = spec.purpose ?? ctx.purpose;
    this.req = governanceRequest({
      execution_id: ctx.executionId, trace_id: ctx.traceId, agent_id: ctx.agentId, user_id: ctx.userId, session_id: ctx.sessionId, tool: spec.tool, action: spec.action,
      resource, args_preview: preview, args_digest: digest, resource_version: version, purpose: purpose ? gov.redactor.text(purpose) : null,
      purpose_source: spec.purpose ? "developer" : "agent", consequence: spec.consequence ?? null, reversible: spec.reversible ?? null, data_shared: spec.dataShared ?? null, context,
    });
  }
  #version(): string | null { return this.spec.resourceVersion ? sha256Hex(String(this.spec.resourceVersion(...this.args))) : null; }

  emit(type: EventType, extra: Partial<GovernanceEvent> = {}): GovernanceEvent {
    const event = this.gov.emit(type, this.ctx, { parent_id: this.lastEvent ?? this.ctx.rootEvent, action: this.req.action, resource: this.gov.redactor.text(this.req.resource), ...extra });
    this.lastEvent = event.id;
    return event;
  }
  #combine(d: Decision): Decision {
    const effect = stricter(d.effect, this.extra[0]);
    return effect === d.effect ? d : { ...d, effect, reason: this.extra[1], source: "hook" };
  }
  async begin(): Promise<void> {
    this.gov.ensureStarted(this.ctx);
    this.emit("TOOL_REQUESTED", { metadata: { tool: this.spec.tool, args_digest: this.req.args_digest, request_id: this.req.request_id } });
    if (this.problem) this.block(PolicyIndeterminate, this.problem);
    if (!this.gov.consentEnabled) return;
    const decision = this.gov.policy.evaluate(this.req, this.spec.policy);
    if (decision.effect === "ALLOW" || decision.effect === "ASK") this.extra = await this.gov.runBeforeHooks(this.req, this.ctx);
    this.decision = this.#combine(decision);
    this.emit("POLICY_EVALUATED", { module: "consent", decision: this.decision.effect, policy_version: this.decision.policy_version,
      metadata: { reason: this.decision.reason, matched: this.decision.matched, risk: this.decision.risk } });
  }
  block(error: BlockedClass & { prototype: GovernanceBlocked }, reason: string): never {
    const failure = new error(`${this.req.action} on ${this.gov.redactor.text(this.req.resource)} was blocked: ${reason}`,
      { decision: this.decision, requestId: this.requestId, executionId: this.ctx.executionId });
    const event = this.emit("ACTION_BLOCKED", { module: "consent", decision: this.problem ? "INDETERMINATE" : this.decision?.effect ?? null,
      policy_version: this.decision?.policy_version ?? null, outcome: "blocked", metadata: { reason, code: failure.code } });
    this.#record(event, "blocked");
    this.finish("blocked");
    throw failure;
  }
  #record(event: GovernanceEvent, outcome: string): void {
    this.ctx.actions.push({ event_id: event.id, tool: this.spec.tool, action: this.req.action, resource: event.resource ?? "", decision: event.decision, outcome, at: event.timestamp });
  }

  /** The last step before execution. true: go. false: consent is still needed. */
  gate(): boolean {
    const { gov } = this;
    if (this.spec.resourceVersion) {
      let current: string | null;
      try { current = this.#version(); } catch (e) { return this.block(PolicyIndeterminate, `the resource could not be re-checked (${errorName(e)})`); }
      if (current !== this.req.resource_version) this.block(ApprovalInvalid, "the resource changed after the request was made");
    }
    const failure = gov.storage.transaction((): [BlockedClass, string] | "ask" | null => {
      if (gov.closed) return [GovernanceUnavailable, "governance is shutting down"];
      if (gov.consentEnabled) {
        this.decision = this.#combine(gov.policy.evaluate(this.req, this.spec.policy));
        const { effect, reason } = this.decision;
        if (effect === "INDETERMINATE") return [PolicyIndeterminate, reason];
        if (effect === "DENY") return [ActionDenied, reason];
        if (effect === "ASK" || this.token !== null) {
          try { this.grant = gov.consent.useGrant(this.req, { token: this.token, requestId: this.requestId }); } catch (e) {
            if (e instanceof ApprovalInvalid) return [ApprovalInvalid, e.message];
            throw e;
          }
          if (!this.grant) return "ask";
          this.decision = { ...this.decision, effect: "ALLOW", source: "consent", grant_id: this.grant.id, reason: `${this.grant.kind} consent from ${this.grant.granted_by}` };
        }
      }
      if (this.key) {
        const holder = gov.storage.claimKey(this.key, this.ctx.executionId);
        if (holder) {
          this.key = null;
          if (this.grant?.kind === "once") gov.consent.saveGrant(this.grant); // the approval was not used
          return [DuplicateExecution, `an operation with this idempotency key already ran or is running (${holder})`];
        }
      }
      this.emit("ACTION_ALLOWED", { module: gov.consentEnabled ? "consent" : "core", decision: this.decision?.effect ?? null, policy_version: this.decision?.policy_version ?? null,
        metadata: { grant_id: this.grant?.id ?? null, reason: this.decision?.reason ?? "consent module is not enabled" } });
      return null;
    });
    if (failure === "ask") return false;
    if (failure) this.block(failure[0], failure[1]);
    return true;
  }
  ask(): ApprovalRequest {
    const request = this.gov.consent.createRequest(this.req, this.decision!, this.gov.agentNames.get(this.ctx.agentId) ?? null);
    this.requestId = request.id;
    return request;
  }
  /** true once approved; throws if the request ended any other way. */
  checkWait(deadline: number): boolean {
    const request = this.gov.consent.getRequest(this.requestId!);
    if (request.status === "approved") return true;
    if (request.status === "denied") this.block(ConsentDenied, `${request.resolved_by} denied it${request.resolution_reason ? `: ${request.resolution_reason}` : ""}`);
    if (request.status !== "pending") this.block(ConsentExpired, "nobody approved it in time");
    if (this.gov.closed) this.block(GovernanceUnavailable, "governance shut down while waiting for approval");
    if (Date.now() >= deadline) this.block(ConsentExpired, "nobody approved it in time");
    return false;
  }
  async runHandler(handler: ApprovalHandler, request: ApprovalRequest): Promise<void> {
    let timer: NodeJS.Timeout | undefined;
    const late = Symbol("late");
    let answer: ApprovalAnswer | typeof late;
    try {
      answer = await Promise.race([Promise.resolve(handler(request)), new Promise<typeof late>((r) => { timer = setTimeout(() => r(late), this.gov.approvalTimeoutMs); })]);
    } catch (e) {
      this.gov.consent.cancel(request.id, "approval handler failed");
      return this.block(PolicyIndeterminate, `the approval handler failed (${errorName(e)})`);
    } finally { clearTimeout(timer); }
    if (answer === late) { this.gov.consent.cancel(request.id, "approval handler timed out"); return this.block(ConsentExpired, "nobody approved it in time"); }
    if (answer === null || answer === undefined) return;
    const decision = typeof answer === "boolean" ? { approved: answer } : (answer as ApprovalDecision);
    const principal: Principal = this.ctx.userId ? { id: this.ctx.userId, role: "user" } : { id: "approval_handler", role: "admin" };
    try { this.gov.consent.resolve(request.id, decision, principal); } catch (e) {
      if (!(e instanceof ConsentStateError)) throw e;
      if (this.gov.consent.getRequest(request.id).status !== "pending") return; // someone already answered elsewhere; their answer stands
      this.gov.consent.cancel(request.id, "approval handler gave an unusable decision");
      this.block(PolicyIndeterminate, `the approval handler's decision could not be used: ${e.message}`);
    }
  }

  async succeeded(result: unknown): Promise<void> {
    const { gov } = this;
    let event: GovernanceEvent;
    try {
      const revoked = this.grant !== null && this.grant.kind !== "once" && gov.consent.isRevoked(this.grant.id);
      event = this.emit("ACTION_EXECUTED", { decision: this.decision?.effect ?? null, outcome: "executed", metadata: revoked ? { revoked_during_execution: true } : {} });
      this.#record(event, "executed");
      if (this.key) gov.storage.settleKey(this.key, "done");
    } catch (e) { throw new RecordingError(`${this.req.action} ran, but its outcome could not be recorded: ${messageOf(e)}`, result, { cause: e }); }
    const info = { execution_id: this.ctx.executionId, action: this.req.action, tool: this.spec.tool, resource: this.req.resource, outcome: "executed" };
    if (gov.proofEnabled && this.spec.evidence !== false) {
      try { gov.capture(this, result, event); } catch (e) { this.gap(`evidence from ${this.spec.tool} could not be captured (${errorName(e)})`); }
    }
    await gov.runAfterHooks(info, result, this);
    try { this.finish("completed"); } catch (e) { throw new RecordingError(`${this.req.action} ran, but its outcome could not be recorded: ${messageOf(e)}`, result, { cause: e }); }
  }
  gap(message: string): void {
    this.ctx.warn(message);
    this.ctx.gaps.push(message);
    try { this.emit("EVIDENCE_FAILED", { module: "proof", outcome: "failed", metadata: { reason: message } }); } catch (e) { this.gov.log(`could not record an evidence failure: ${messageOf(e)}`); }
  }
  async failed(error: unknown): Promise<void> {
    const outcome = error instanceof ToolTimeout ? "unknown" : "failed";
    try {
      const event = this.emit("ACTION_FAILED", { decision: this.decision?.effect ?? null, outcome, metadata: { error: errorName(error), message: messageOf(error).slice(0, 300) } });
      this.#record(event, outcome);
      if (this.key) this.gov.storage.settleKey(this.key, outcome === "unknown" ? "unknown" : null); // a claimed key stops an unsafe retry
      for (const hook of this.gov.hooks.error) await hook(this.req, error);
      this.finish("failed");
    } catch (e) { throw new RecordingError(`${this.req.action} started and failed, and that could not be recorded: ${messageOf(e)}`, undefined, { cause: error }); }
  }
  finish(status: string): void { if (this.standalone) this.gov.endExecution(this.ctx, status); }
}

/** Entry point. Runs in-process; nothing here needs a server, a cloud account or an LLM. */
export class Governance {
  readonly modules: Array<"consent" | "proof">;
  readonly consentEnabled: boolean;
  readonly proofEnabled: boolean;
  readonly storage: Storage;
  readonly keyring: Keyring;
  readonly redactor: Redactor;
  readonly policy: PolicyEngine;
  readonly consent: ConsentEngine;
  readonly plugins: PluginRegistry;
  readonly hooks = new Hooks();
  readonly approvalTimeoutMs: number;
  /** @internal */ readonly agentNames = new Map<string, string>();
  /** @internal */ readonly log: (message: string) => void;
  /** @internal */ readonly adapters: Array<{ matches: (tool: unknown) => boolean; wrap: (gov: Governance, tool: any, options: ToolOptions) => unknown }> = [];
  closed = false;
  readonly #o: GovernanceOptions;
  readonly #dataDir: string | null;
  readonly #extractor: ClaimExtractor;
  readonly #verifier: ClaimVerifier;
  readonly #subscribers: Array<(event: GovernanceEvent) => void> = [];

  constructor(options: GovernanceOptions = {}) {
    const known = ["consent", "proof"] as const;
    const modules: readonly string[] = options.modules ?? known;
    const unknown = modules.filter((m) => !(known as readonly string[]).includes(m));
    if (unknown.length) throw new ConfigurationError(`unknown modules: ${unknown.join(", ")}`);
    if (!modules.length) throw new ConfigurationError("no modules enabled, so nothing would be governed. Use 'consent', 'proof' or both; to switch governance off, use your agent without the wrapper");
    const mode = options.mode ?? "local";
    if (mode !== "local" && mode !== "memory") throw new ConfigurationError("mode must be 'local' (SQLite file) or 'memory' (nothing kept)");
    if (options.onAsk !== undefined && options.onAsk !== "wait" && options.onAsk !== "throw") throw new ConfigurationError("onAsk must be 'wait' or 'throw'");
    this.#o = options;
    this.modules = known.filter((m) => modules.includes(m));
    this.consentEnabled = modules.includes("consent");
    this.proofEnabled = modules.includes("proof");
    this.#dataDir = mode === "local" ? options.dataDir ?? ".governance" : null;
    this.log = options.log ?? ((m) => console.warn(`[governance-os] ${m}`));
    this.storage = options.storage ?? new SQLiteStorage(this.#dataDir ? join(this.#dataDir, "governance.db") : ":memory:");
    this.keyring = new Keyring(this.#dataDir ? join(this.#dataDir, "keys") : null);
    this.redactor = new Redactor(options.redactPatterns);
    const policies = options.policy === undefined ? [] : Array.isArray(options.policy) ? options.policy : [options.policy];
    this.policy = new PolicyEngine(this.storage, this.keyring, policies.map(parsePolicy), new RiskEngine(options.riskRules));
    this.approvalTimeoutMs = options.approvalTimeoutMs ?? 300_000;
    this.consent = new ConsentEngine(this.storage, this.keyring, this.redactor, this.approvalTimeoutMs, options.approvalValidityMs ?? 300_000);
    this.#extractor = options.extractor ?? new HeuristicExtractor();
    this.#verifier = options.verifier ?? new LexicalVerifier(this.redactor);
    this.plugins = new PluginRegistry((i, active) => this.#pluginChanged(i, active), (id) => this.pluginEnabled(id));
    if (options.signReceipts) this.keyring.publicKey(); // fail at startup, not at the first receipt
    if (options.evidence?.retentionDays !== undefined) this.storage.purgeEvidence(nowIso(-86_400_000 * options.evidence.retentionDays));
  }

  // -- wrapping
  /** Wrap an agent. Its tools are replaced on a copy; what could not be covered is listed in `.coverage`. */
  protect<A extends object>(agent: A, options: ProtectOptions = {}): ProtectedAgent<A> { return protect(this, agent, options); }
  /** Wrap a function or tool object. Wrapped operations always return a promise. */
  protectTool<T>(tool: T, options: ToolOptions = {}): T { return protectTool(this, tool, options); }
  /** Teach `protect` about a framework's tool type. */
  registerAdapter<T>(matches: (tool: unknown) => boolean, wrap: (gov: Governance, tool: T, options: ToolOptions) => unknown): void { this.adapters.push({ matches, wrap }); }

  // -- events
  /** @internal */
  emit(type: EventType, ctx: ExecutionContext | null, extra: Partial<GovernanceEvent> = {}): GovernanceEvent {
    const event: GovernanceEvent = {
      id: newId("evt"), type, timestamp: nowIso(), execution_id: ctx?.executionId ?? null, trace_id: ctx?.traceId ?? null, parent_id: null, agent_id: ctx?.agentId ?? null,
      user_id: ctx?.userId ?? null, session_id: ctx?.sessionId ?? null, module: "core", action: null, resource: null, decision: null, policy_version: null, outcome: null, ...extra,
      metadata: this.redactor.value(extra.metadata ?? {}) as Record<string, Json>,
    };
    this.storage.appendEvent(event);
    for (const fn of this.#subscribers) try { fn(event); } catch (e) { this.log(`event subscriber failed: ${messageOf(e)}`); }
    return event;
  }
  /** Observe orchestrator events. Exceptions are logged and cannot affect a decision. */
  subscribe(fn: (event: GovernanceEvent) => void): void { this.#subscribers.push(fn); }

  // -- executions
  #doc(ctx: ExecutionContext, status: string, extra: Record<string, unknown> = {}) {
    return { id: ctx.executionId, trace_id: ctx.traceId, agent_id: ctx.agentId, user_id: ctx.userId, session_id: ctx.sessionId, status, started_at: ctx.startedAt, modules: this.modules, sdk: "typescript", ...extra };
  }
  /** @internal */
  ensureStarted(ctx: ExecutionContext): void {
    if (ctx.started) return;
    try {
      this.storage.transaction(() => {
        this.storage.putExecution(this.#doc(ctx, "running"));
        ctx.rootEvent = this.emit("AGENT_STARTED", ctx, { metadata: { modules: this.modules } }).id;
      });
    } catch (e) { throw new GovernanceUnavailable(`nothing was run because the audit store is unavailable: ${messageOf(e)}`, {}, { cause: e }); }
    ctx.started = true;
  }
  /** @internal */
  endExecution(ctx: ExecutionContext, status: string, extra: Record<string, unknown> = {}): void { this.storage.putExecution(this.#doc(ctx, status, { ended_at: nowIso(), warnings: ctx.warnings, ...extra })); }
  /** @internal */
  newContext(id: Identity & { purpose?: string } = {}): ExecutionContext {
    return new ExecutionContext(id.agentId ?? "default", id.userId ?? this.#o.userId ?? null, id.sessionId ?? this.#o.sessionId ?? null, id.purpose ?? null);
  }

  /** Group tool calls you make yourself into one execution. Call `run.finish(output)` for a receipt. */
  async execution<T>(identity: Identity & { purpose?: string }, fn: (run: Execution) => T | Promise<T>): Promise<T> {
    const ctx = this.newContext(identity);
    this.ensureStarted(ctx);
    const run = new Execution(this, ctx);
    try {
      const out = await contexts.run(ctx, () => fn(run));
      if (!run.result) this.endExecution(ctx, "completed");
      return out;
    } catch (e) { await this.failExecution(ctx, e); throw e; }
  }
  /** @internal */
  async failExecution(ctx: ExecutionContext, error: unknown): Promise<void> {
    try {
      this.ensureStarted(ctx);
      this.emit("AGENT_FAILED", ctx, { parent_id: ctx.rootEvent, outcome: "failed", metadata: { error: errorName(error), message: messageOf(error).slice(0, 300) } });
      if (this.proofEnabled && (ctx.evidence.length || ctx.actions.length))
        await this.#makeReceipt(ctx, [], null, "failed", ["The execution failed before producing a final output, so no claims were checked."]);
      this.endExecution(ctx, "failed", { error: errorName(error) });
    } catch (e) { this.log(`could not record a failed execution: ${messageOf(e)}`); }
  }

  // -- the pipeline
  /** Run `fn` under governance. This is the generic middleware insertion point. */
  async execute<T>(spec: ToolSpec, fn: (...args: any[]) => T | Promise<T>, args: unknown[] = [], options: { agentId?: string; requireContext?: boolean; approvalToken?: string } = {}): Promise<T> {
    let ctx = currentExecution();
    const standalone = ctx === null;
    if (!ctx) {
      if (options.requireContext) throw new ContextLost("this tool belongs to a protected agent but was called outside a run, so the user and session are unknown. Call it through the agent");
      ctx = this.newContext({ agentId: options.agentId });
    }
    if (this.closed) throw new GovernanceUnavailable("governance has been closed");
    let call: Call;
    try {
      call = new Call(this, spec, args, ctx, standalone, options.approvalToken ?? null);
      await call.begin();
      while (!call.gate()) {
        const request = call.ask();
        await this.#notify(request);
        const deadline = Date.now() + this.approvalTimeoutMs;
        if (this.#o.approvalHandler) await call.runHandler(this.#o.approvalHandler, request);
        if (this.#o.onAsk === "throw" && this.consent.getRequest(request.id).status === "pending") call.block(ConsentRequired, `it needs approval (request ${request.id})`);
        for (let delay = 20; !call.checkWait(deadline); delay = Math.min(delay * 1.5, 500)) await sleep(delay);
      }
    } catch (e) {
      if (e instanceof StorageError) throw new GovernanceUnavailable(`nothing was run because the governance store failed: ${e.message}`, {}, { cause: e });
      throw e;
    }
    let result: T;
    let timer: NodeJS.Timeout | undefined;
    try {
      const running = Promise.resolve().then(() => fn(...call.args));
      result = spec.timeoutMs ? await Promise.race([running, new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new ToolTimeout(`${spec.tool} did not finish within ${spec.timeoutMs}ms; it may still have taken effect`)), spec.timeoutMs);
      })]) : await running;
    } catch (e) { await call.failed(e); throw e; } finally { clearTimeout(timer); }
    await call.succeeded(result);
    return result;
  }
  async #notify(request: ApprovalRequest): Promise<void> {
    for (const hook of this.hooks.approval) try { await hook(request); } catch (e) { this.log(`approval hook failed: ${messageOf(e)}`); }
    if (!this.#o.approvalHandler && this.#o.onAsk !== "throw")
      this.log(`${request.agent_name ?? request.agent_id} wants to run ${request.action} on ${request.resource} and is waiting for approval.` +
        (this.#dataDir ? ` Approve in the dashboard, or with: governance-os approve ${request.id} --data-dir ${this.#dataDir}` : ""));
  }

  // -- hooks and plugins
  /** @internal */
  async runBeforeHooks(req: GovernanceRequest, ctx: ExecutionContext): Promise<[Effect, string]> {
    let worst: [Effect, string] = ["ALLOW", ""];
    const consider = (answer: unknown, who: string) => {
      if (answer === null || answer === undefined) return;
      const a = answer as { effect?: unknown; reason?: unknown };
      const valid = typeof a === "object" && ["ALLOW", "ASK", "DENY", "INDETERMINATE"].includes(a.effect as string);
      const next: [Effect, string] = valid ? [a.effect as Effect, `${who}: ${String(a.reason ?? "no reason given").slice(0, 300)}`] : ["INDETERMINATE", `${who} returned a malformed decision`];
      if (stricter(worst[0], next[0]) !== worst[0]) worst = next;
    };
    for (const hook of this.hooks.before) {
      try { consider(await hook(req), hook.name || "hook"); } catch (e) { consider({ effect: "INDETERMINATE", reason: `failed with ${errorName(e)}` }, hook.name || "hook"); }
    }
    for (const item of this.plugins.withHook("before_execution")) {
      const { args_digest: _, args_preview, ...rest } = req;
      try { consider(await this.plugins.call(item, "before_execution", item.granted.includes("args.read") ? { ...rest, args_preview } : rest), `plugin ${item.manifest.id}`); }
      catch (e) { this.#pluginError(ctx, item, messageOf(e)); consider({ effect: "INDETERMINATE", reason: messageOf(e) }, "governance"); }
    }
    return worst;
  }
  #pluginError(ctx: ExecutionContext, item: RegisteredPlugin, message: string): void {
    ctx.warn(message);
    try { this.emit("PLUGIN_ERROR", ctx, { module: "plugin", outcome: "failed", metadata: { plugin: item.manifest.id, message } }); } catch (e) { this.log(`could not record a plugin error: ${messageOf(e)}`); }
  }
  /** @internal */
  async runAfterHooks(info: Record<string, Json>, result: unknown, call: Call): Promise<void> {
    const { ctx } = call;
    for (const hook of this.hooks.after) try { await hook(info, result); } catch (e) { ctx.warn(`afterExecution hook failed (${errorName(e)})`); }
    if (this.proofEnabled) for (const hook of this.hooks.evidence) {
      try { for (const c of (await hook(info, result)) ?? []) this.#store(ctx, c, "application", String(info.tool), call.lastEvent); } catch (e) { call.gap(`evidence hook failed (${errorName(e)})`); }
    }
    for (const name of ["after_execution", "collect_evidence"] as const) for (const item of this.plugins.withHook(name)) {
      if (name === "collect_evidence" && !this.proofEnabled) continue;
      try {
        const data = item.granted.includes("output.read") ? { ...info, result: this.redactor.value(toJson(result)) } : info;
        const answer = (await this.plugins.call(item, name, data)) ?? [];
        if (!Array.isArray(answer) || !answer.every(isPlain)) throw new GovernanceError(`plugin ${item.manifest.id} returned malformed data from ${name}`);
        for (const entry of answer.slice(0, 20)) {
          if (name === "after_execution") this.emit("PLUGIN_EVENT", ctx, { module: "plugin", parent_id: call.lastEvent, metadata: { plugin: item.manifest.id, data: toJson(entry) } });
          else this.#store(ctx, captureFromRecord(entry), `plugin:${item.manifest.id}`, String(info.tool), call.lastEvent);
        }
      } catch (e) { this.#pluginError(ctx, item, messageOf(e)); }
    }
  }
  /** In-process plugins need `trusted: true`. Use `ProcessPlugin.start([...])` for anything you have not reviewed. */
  async registerPlugin(plugin: GovernancePlugin, options: { trusted?: boolean; grant?: Capability[]; config?: Record<string, Json> } = {}): Promise<PluginManifest> {
    this.#requireOutside("register plugins");
    return this.plugins.register(plugin, options);
  }
  #pluginChanged(item: RegisteredPlugin, active: boolean): void {
    const { config_schema: _, ...manifest } = item.manifest;
    this.storage.putDoc("plugins", item.manifest.id, { ...manifest, granted: item.granted, hooks: item.hooks, isolated: item.isolated, active, last_error: item.lastError });
  }
  /** Disabled only by an authentic administrative record; a forged or damaged one is ignored. */
  pluginEnabled(id: string): boolean {
    const value = this.storage.getMeta(`plugin-disabled:${id}`);
    return !(value && this.keyring.check("plugin-disabled", id, value));
  }
  setPluginEnabled(id: string, enabled: boolean, options: { actor: string }): void {
    this.#requireOutside("change plugins");
    this.storage.transaction(() => {
      this.storage.setMeta(`plugin-disabled:${id}`, enabled ? "" : this.keyring.mac("plugin-disabled", id));
      this.emit("POLICY_CHANGED", null, { module: "plugin", outcome: enabled ? "enabled" : "disabled", metadata: { plugin: id, by: options.actor } });
    });
  }

  // -- proof
  /** @internal */
  capture(call: Call, result: unknown, event: GovernanceEvent): void {
    const { spec, req, ctx } = call;
    if (result !== null && typeof result === "object" && (Symbol.asyncIterator in result || result instanceof ReadableStream || (Symbol.iterator in result && "next" in result)))
      return call.gap(`${spec.tool} returned a stream, which is not captured`);
    const mapper = typeof spec.evidence === "function" ? spec.evidence : defaultMapper;
    const captures = [mapper(result, { tool: spec.tool, action: req.action, resource: req.resource, sourceType: spec.sourceType }) ?? []].flat();
    if (captures.length > MAX_ITEMS) call.gap(`${spec.tool} returned ${captures.length} items; only the first ${MAX_ITEMS} were recorded`);
    for (const c of captures.slice(0, MAX_ITEMS))
      this.#store(ctx, echoesInput(c.text, call.named) ? { ...c, observation: "model_interpretation", metadata: { ...c.metadata, echoes_input: true } } : c, "runtime", spec.tool, event.id);
  }
  #store(ctx: ExecutionContext | null, c: Capture, capturedBy: string, method: string, parent: string | null): EvidenceItem {
    const live = toLive(c, { config: this.#o.evidence ?? {}, redactor: this.redactor, identity: {
      execution_id: ctx?.executionId ?? null, agent_id: ctx?.agentId ?? null, user_id: ctx ? ctx.userId : this.#o.userId ?? null, captured_by: capturedBy, retrieval_method: method,
      provenance: [ctx?.rootEvent, parent].filter((p): p is string => !!p) } });
    const { item } = live;
    const earlier = ctx?.evidence.find((e) => e.item.source_id === item.source_id && e.item.content_hash === item.content_hash && e.item.captured_by === capturedBy);
    this.storage.transaction(() => {
      if (!earlier) {
        const before = this.storage.listEvidence({ source_id: item.source_id, user_id: item.user_id ?? undefined }, 1)[0];
        if (before && before.content_hash !== item.content_hash) item.metadata.changed_since = before.retrieved_at;
        this.storage.putEvidence(item);
      }
      this.emit("SOURCE_RETRIEVED", ctx, { module: "proof", parent_id: parent, resource: item.source_id, outcome: "recorded", metadata: {
        evidence_id: (earlier?.item ?? item).id, content_hash: item.content_hash, captured_by: capturedBy, source_type: item.source_type, completeness: item.completeness,
        ...(earlier ? { repeated_retrieval: true } : {}) } });
    });
    if (earlier) return earlier.item;
    ctx?.evidence.push(live);
    return item;
  }
  /** Record a source your application fetched itself. Inside an agent run it is attributed to the agent and cannot support claims. */
  registerEvidence(capture: Capture): EvidenceItem {
    this.#need("proof");
    const ctx = currentExecution();
    return this.#store(ctx, capture, ctx ? "agent" : "application", "registerEvidence", ctx?.rootEvent ?? null);
  }
  /** Check claims against this execution's evidence, or against stored excerpts you pass in. */
  async verifyClaims(claims: Array<string | Claim>, evidence?: EvidenceItem[]): Promise<Claim[]> {
    this.#need("proof");
    const live = evidence ? evidence.map((item) => ({ item, text: item.excerpt ?? "" })) : currentExecution()?.evidence ?? [];
    return this.#verifier.verify(claims.map((c) => (typeof c === "string" ? newClaim(c) : c)), live);
  }
  async #verify(ctx: ExecutionContext, claims: Claim[]): Promise<Claim[]> {
    try { claims = await this.#verifier.verify(claims, [...ctx.evidence]); } catch (e) {
      ctx.gaps.push(`claim verification failed (${errorName(e)})`);
      return claims.map((c) => ({ ...c, status: "NOT_CHECKED", explanation: "verification failed" }));
    }
    const known = new Set(ctx.evidence.map((e) => e.item.id));
    for (const item of this.plugins.withHook("verify_claims")) {
      try {
        const answers = await this.plugins.call(item, "verify_claims", {
          claims: claims.map((c) => ({ claim_id: c.claim_id, text: c.text, status: c.status })),
          evidence: ctx.evidence.map(({ item: { excerpt: _, ...rest }, text }) => (item.granted.includes("evidence.read") ? { ...rest, text: this.redactor.text(text) } : rest)),
        }) as Array<{ claim_id: string; status: ClaimStatus; evidence_ids?: string[]; explanation?: string }> | null;
        const byId = new Map((answers ?? []).map((a) => [a.claim_id, a]));
        claims = claims.map((c) => {
          const a = byId.get(c.claim_id);
          if (!a) return c;
          const ids = (a.evidence_ids ?? []).filter((i) => known.has(i));
          if (!CLAIM_STATUSES.includes(a.status)) throw new GovernanceError(`plugin ${item.manifest.id} sent invalid assessments`);
          if (["SUPPORTED", "PARTIALLY_SUPPORTED", "CONTRADICTED"].includes(a.status) && !ids.length) throw new GovernanceError(`plugin ${item.manifest.id} reached a verdict without citing captured evidence`);
          return { ...c, status: a.status, evidence_ids: ids, supporting: [], contradicting: [], method: `plugin:${item.manifest.id}`, verified_at: nowIso(), explanation: this.redactor.text(String(a.explanation ?? "")).slice(0, 500) };
        });
      } catch (e) { this.#pluginError(ctx, item, messageOf(e)); }
    }
    return claims;
  }
  async #makeReceipt(ctx: ExecutionContext, claims: Claim[], text: string | null, status: string, extra: string[] = []): Promise<EvidenceReceipt> {
    const urls = [...new Set([...(text ? findUrls(text) : []), ...claims.flatMap((c) => c.citations)])];
    const citations = await checkCitations(urls.slice(0, 50), claims, ctx.evidence, this.#o.checkLinks ? this.#o.fetcher ?? fetchPublic : null);
    const limitations = [...extra, ...ctx.gaps];
    if (text !== null && !claims.length) limitations.push("No assessable claims were found in the output.");
    if (claims.length && !urls.length) limitations.push("The output contained no citations.");
    if (!this.#o.checkLinks && urls.length) limitations.push("Cited links were not opened to check that they work.");
    if (urls.length > 50) limitations.push("Only the first 50 citations were checked.");
    const receipt = seal({
      schema_version: "1.0", receipt_id: newId("receipt"), execution_id: ctx.executionId, agent_id: ctx.agentId, user_id: ctx.userId, generated_at: nowIso(), execution_status: status,
      output_hash: text === null ? null : sha256Hex(text), extraction_method: this.#extractor.name, claims, sources: ctx.evidence.map((e) => e.item), citations, actions: [...ctx.actions],
      provenance: provenance(ctx, claims, text), summary: summarise(claims), limitations: [...limitations, ...DEFAULTS.limitations],
      integrity: { algorithm: "SHA-256", canonicalization: "RFC8785", receipt_hash: "", signature_algorithm: null, key_id: null, signature: null },
    }, this.#o.signReceipts ? this.keyring : null);
    this.storage.transaction(() => {
      this.storage.putReceipt(receipt);
      for (const c of claims) {
        this.emit("CLAIM_EXTRACTED", ctx, { module: "proof", parent_id: ctx.rootEvent, metadata: { claim_id: c.claim_id } });
        if (c.status !== "NOT_CHECKED") this.emit("CLAIM_VERIFIED", ctx, { module: "proof", outcome: c.status, metadata: { claim_id: c.claim_id, evidence_ids: c.evidence_ids, method: c.method } });
      }
      this.emit("EVIDENCE_GENERATED", ctx, { module: "proof", metadata: { sources: ctx.evidence.length, claims: claims.length } });
      this.emit("RECEIPT_CREATED", ctx, { module: "proof", outcome: "created", metadata: { receipt_id: receipt.receipt_id, receipt_hash: receipt.integrity.receipt_hash } });
    });
    return receipt;
  }
  /** @internal */
  async finishRun<T>(ctx: ExecutionContext, output: T, coverage: Coverage | null): Promise<GovernedResult<T>> {
    this.ensureStarted(ctx);
    let receipt: EvidenceReceipt | null = null;
    let status: "completed" | "partial" = "completed";
    if (this.proofEnabled) {
      try {
        const text = outputText(output);
        if (text === null) ctx.gaps.push("The output is not text, so no claims were extracted.");
        let claims: Claim[] = [];
        try { claims = text ? await this.#extractor.extract(text) : []; } catch (e) { ctx.gaps.push(`claim extraction failed (${errorName(e)})`); }
        claims = (await this.#verify(ctx, claims)).map((c) => ({ ...c, text: this.redactor.text(c.text), ...(this.#o.evidence?.store === "none" ? { supporting: [], contradicting: [] } : {}) }));
        receipt = await this.#makeReceipt(ctx, claims, text, status);
        for (const hook of this.hooks.receipt) try { await hook(receipt); } catch (e) { ctx.warn(`onReceipt hook failed (${errorName(e)})`); }
      } catch (e) {
        status = "partial";
        ctx.warn(`no evidence receipt was created (${errorName(e)})`);
        try { this.emit("RECEIPT_FAILED", ctx, { module: "proof", outcome: "failed", metadata: { error: errorName(e) } }); } catch { /* reported in warnings */ }
      }
    }
    try {
      this.emit("AGENT_FINISHED", ctx, { parent_id: ctx.rootEvent, outcome: status });
      this.endExecution(ctx, status, { receipt_id: receipt?.receipt_id ?? null });
    } catch (e) { throw new RecordingError(`the agent finished, but that could not be recorded: ${messageOf(e)}`, output, { cause: e }); }
    return { output, executionId: ctx.executionId, auditId: ctx.executionId, status, evidence: ctx.evidence.map((e) => e.item), receipt, actions: [...ctx.actions],
      warnings: [...new Set([...ctx.warnings, ...ctx.gaps])], coverage, modules: [...this.modules] };
  }

  // -- public operations
  #need(module: "consent" | "proof"): void { if (!this.modules.includes(module)) throw new ConfigurationError(`the ${module} module is not enabled`); }
  #requireOutside(what: string): void { if (currentExecution()) throw new AuthorizationError(`an agent cannot ${what}; this was called from inside an agent run`); }
  /** Inside a run, reads are limited to that run's user. */
  #scope(userId?: string): string | undefined {
    const ctx = currentExecution();
    if (!ctx) return userId;
    if (userId !== undefined && userId !== ctx.userId) throw new AuthorizationError("an agent cannot read another user's records");
    return ctx.userId ?? "\0none";
  }
  #request(action: string, resource: string, id: Identity & { purpose?: string }): GovernanceRequest {
    return governanceRequest({ action, resource: normalizeResource(resource), agent_id: id.agentId ?? "default", user_id: id.userId ?? this.#o.userId ?? null, session_id: id.sessionId ?? this.#o.sessionId ?? null, purpose: id.purpose ?? null });
  }
  /** What the policy says right now. Informational: it does not authorise or execute anything. */
  evaluate(action: string, resource = "unspecified", identity: Identity = {}): Decision { this.#need("consent"); return this.policy.evaluate(this.#request(action, resource, identity)); }
  /** Ask ahead of time. Approve for a session or duration; a one-time approval binds to exact arguments, which are not known yet. */
  requestConsent(action: string, resource = "unspecified", identity: Identity & { purpose?: string } = {}): ApprovalRequest {
    this.#need("consent");
    const req = this.#request(action, resource, identity);
    const decision = this.policy.evaluate(req);
    if (decision.effect === "DENY" || decision.effect === "INDETERMINATE") throw new ActionDenied(`consent cannot be requested: ${decision.reason}`, { decision });
    return this.consent.createRequest(req, decision, this.agentNames.get(req.agent_id) ?? null);
  }
  /** Record a human's answer. The caller is responsible for having authenticated `principal`. */
  resolveConsent(requestId: string, decision: boolean | ApprovalDecision, principal: Principal): { request: ApprovalRequest; grant: ConsentGrant | null; token: string | null } {
    this.#requireOutside("resolve a consent request");
    return this.consent.resolve(requestId, typeof decision === "boolean" ? { approved: decision } : decision, principal);
  }
  revokeConsent(grantId: string, principal: Principal): ConsentGrant { return this.consent.revoke(grantId, principal); }
  listGrants(userId?: string): ConsentGrant[] { return this.consent.grants({ user_id: this.#scope(userId) }); }
  pendingRequests(userId?: string): ApprovalRequest[] {
    return (this.storage.listRequests({ status: "pending", user_id: this.#scope(userId) }, 1000) as ApprovalRequest[]).map((r) => this.consent.getRequest(r.id)).filter((r) => r.status === "pending");
  }
  setPolicy(policy: PolicyInput, options: { actor: string }): number {
    this.#requireOutside("change policy");
    const parsed = parsePolicy(policy);
    return this.storage.transaction(() => {
      const version = this.policy.put(parsed, options.actor);
      this.emit("POLICY_CHANGED", null, { module: "consent", outcome: "saved", metadata: { policy_id: parsed.id, version, by: options.actor } });
      return version;
    });
  }
  deletePolicy(id: string, options: { actor: string }): void {
    this.#requireOutside("change policy");
    this.storage.transaction(() => {
      if (!this.policy.delete(id)) throw new NotFoundError(`no stored policy ${id}`);
      this.emit("POLICY_CHANGED", null, { module: "consent", outcome: "deleted", metadata: { policy_id: id, by: options.actor } });
    });
  }
  listPolicies(): Array<{ source: "code" | "stored"; version: number | null; policy: PolicyInput }> {
    return [...this.policy.codePolicies.map((p) => ({ source: "code" as const, version: null, policy: policyJson(p) })),
      ...this.storage.policyRows().map((r) => ({ source: "stored" as const, version: r.version, policy: JSON.parse(r.body) as PolicyInput }))];
  }
  getReceipt(receiptId: string, userId?: string): EvidenceReceipt {
    const found = this.storage.listReceipts({ id: receiptId, user_id: this.#scope(userId) })[0];
    if (!found) throw new NotFoundError(`no receipt ${receiptId}`);
    return found;
  }
  getAudit(executionId: string, userId?: string): StoredEvent[] { return this.storage.listEvents({ execution_id: executionId, user_id: this.#scope(userId) }); }
  verifyAudit(): ReturnType<Storage["verifyChain"]> { return this.storage.verifyChain(); }
  /** Stop accepting work. Calls waiting for approval are blocked, not executed. */
  async close(): Promise<void> { this.closed = true; await this.plugins.close(); }
}

/** Handle passed to the `Governance.execution` callback. */
export class Execution {
  result: GovernedResult<unknown> | null = null;
  constructor(private readonly governance: Governance, readonly context: ExecutionContext) {}
  get id(): string { return this.context.executionId; }
  async finish<T>(output: T): Promise<GovernedResult<T>> {
    return (this.result ??= await this.governance.finishRun(this.context, output, null)) as GovernedResult<T>;
  }
}

function captureFromRecord(e: Record<string, unknown>): Capture {
  if (typeof e.text !== "string" || typeof e.source_id !== "string") throw new GovernanceError("evidence needs text and source_id");
  const type = (e.source_type ?? "tool_result") as SourceType;
  if (!SOURCE_TYPES.includes(type)) throw new GovernanceError("unknown evidence source_type");
  return { sourceType: type, sourceId: e.source_id, text: e.text, sourceUrl: typeof e.source_url === "string" ? e.source_url : null, title: typeof e.title === "string" ? e.title : null,
    completeness: e.completeness === "full" || e.completeness === "snippet" ? e.completeness : "partial" };
}

export function outputText(output: unknown): string | null {
  if (typeof output === "string") return output;
  if (output === null || typeof output !== "object") return null;
  const o = output as Record<string, unknown>;
  for (const key of ["output", "content", "text", "answer", "result", "report"]) if (typeof o[key] === "string") return o[key];
  return Array.isArray(o.messages) && o.messages.length ? outputText(o.messages.at(-1)) : null;
}

function provenance(ctx: ExecutionContext, claims: Claim[], text: string | null): ProvenanceGraph {
  const root = ctx.rootEvent ?? ctx.executionId;
  const output = `output:${ctx.executionId}`;
  const nodes: ProvenanceGraph["nodes"] = [{ id: root, kind: "execution", label: ctx.agentId }];
  const edges: ProvenanceGraph["edges"] = [];
  for (const a of ctx.actions) { nodes.push({ id: a.event_id, kind: "action", label: a.action, outcome: a.outcome }); edges.push({ from: root, to: a.event_id, kind: "invoked" }); }
  const known = new Set(nodes.map((n) => n.id));
  for (const { item } of ctx.evidence) {
    nodes.push({ id: item.id, kind: "source", label: item.title ?? item.source_id, observation: item.observation });
    edges.push({ from: item.provenance.findLast((p) => known.has(p)) ?? root, to: item.id, kind: "retrieved" });
  }
  if (text !== null) { nodes.push({ id: output, kind: "output", label: "Final response", observation: "model_interpretation" }); edges.push({ from: root, to: output, kind: "produced" }); }
  for (const c of claims) {
    nodes.push({ id: c.claim_id, kind: "claim", label: c.text.slice(0, 120), status: c.status });
    edges.push({ from: output, to: c.claim_id, kind: "states" });
    const contra = new Set(c.contradicting.map((x) => x.evidence_id));
    for (const id of c.evidence_ids) edges.push({ from: id, to: c.claim_id, kind: contra.has(id) ? "contradicts" : "supports" });
  }
  return { nodes, edges };
}
