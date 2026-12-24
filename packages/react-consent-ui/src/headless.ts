/** Everything the prompt does, without React or the DOM. Use it with any framework. */

export interface ConsentRequest {
  id: string;
  status?: string;
  agent_id: string;
  agent_name?: string | null;
  user_id?: string | null;
  session_id?: string | null;
  action: string;
  resource: string;
  args_preview?: unknown;
  purpose?: string | null;
  /** "developer" if the application wrote the purpose; "agent" if the agent did, which makes it only a claim. */
  purpose_source?: string;
  consequence?: string | null;
  reversible?: boolean | null;
  data_shared?: string[] | null;
  risk: string;
  reason?: string;
  created_at?: string;
  expires_at: string;
}
export type ConsentScope = "once" | "session" | "duration" | "persistent";
export interface ConsentAnswer { approved: boolean; scope?: ConsentScope; duration_seconds?: number; reason?: string }
export interface ScopeOption { id: string; scope: ConsentScope; duration_seconds?: number }
export interface ConsentState { status: "waiting" | "sending" | "approved" | "denied" | "expired" | "failed"; error: string | null; remainingMs: number }

export interface ConsentStrings {
  title(agent: string): string;
  agent: string; action: string; resource: string; purpose: string; statedByAgent: string; consequence: string; reversible: string; shares: string; details: string; asked: string;
  yes: string; no: string; notStated: string; nothingShared: string;
  risk(level: string): string;
  scopeLegend: string;
  scope(option: ScopeOption): string;
  scopeHelp(option: ScopeOption): string;
  approve(option: ScopeOption): string;
  deny: string; sending: string; approved: string; denied: string; expired: string; failed: string;
  expiresIn(ms: number): string;
  revoke: string; revoked: string; grantTitle(agent: string, action: string): string; until(date: string): string; untilRevoked: string; untilSessionEnds: string;
}

export function formatDuration(ms: number): string {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 90) return `${s} second${s === 1 ? "" : "s"}`;
  const m = Math.round(s / 60);
  if (m < 90) return `${m} minutes`;
  const h = Math.round(m / 60);
  return h < 36 ? `${h} hours` : `${Math.round(h / 24)} days`;
}
const minutes = (o: ScopeOption) => formatDuration((o.duration_seconds ?? 0) * 1000).replace(/^60 minutes$/, "1 hour");

export const defaultStrings: ConsentStrings = {
  title: (agent) => `${agent} is asking for permission`,
  agent: "Agent", action: "Action", resource: "On", purpose: "Why", statedByAgent: "This is the agent's own explanation.", consequence: "If you approve", reversible: "Can it be undone?",
  shares: "Information shared", details: "Exact details", asked: "Why you were asked",
  yes: "Yes", no: "No", notStated: "Not stated", nothingShared: "None",
  risk: (level) => ({ LOW: "Low risk", MEDIUM: "Medium risk", HIGH: "High risk", CRITICAL: "Critical risk" })[level] ?? level,
  scopeLegend: "How long should this last?",
  scope: (o) => o.scope === "once" ? "Just this once" : o.scope === "session" ? "This session" : o.scope === "duration" ? `For ${minutes(o)}` : "Until I revoke it",
  scopeHelp: (o) => o.scope === "once" ? "Covers exactly these details, one time." : "The agent can repeat this action on this resource, with different details, without asking.",
  approve: (o) => o.scope === "once" ? "Approve once" : o.scope === "session" ? "Approve for this session" : o.scope === "duration" ? `Approve for ${minutes(o)}` : "Approve until revoked",
  deny: "Deny", sending: "Sending your answer…", approved: "Approved", denied: "Denied", expired: "This request expired. Nothing was done.", failed: "Your answer was not saved. Try again.",
  expiresIn: (ms) => `Expires in ${formatDuration(ms)}`,
  revoke: "Revoke", revoked: "Revoked", grantTitle: (agent, action) => `${agent} can ${action}`, until: (d) => `Until ${d}`, untilRevoked: "Until you revoke it", untilSessionEnds: "Until this session ends",
};

/** Broader approvals are not offered for critical actions, or for a session that does not exist. */
export function scopeOptions(request: ConsentRequest, durations: number[] = [900]): ScopeOption[] {
  const once: ScopeOption = { id: "once", scope: "once" };
  if (request.risk === "CRITICAL") return [once];
  return [once, ...(request.session_id ? [{ id: "session", scope: "session" as const }] : []), ...durations.map((d): ScopeOption => ({ id: `duration-${d}`, scope: "duration", duration_seconds: d }))];
}

type Send = (answer: ConsentAnswer, request: ConsentRequest) => unknown;
export interface ConsentController {
  getState(): ConsentState;
  subscribe(listener: () => void): () => void;
  approve(option?: ScopeOption): Promise<void>;
  deny(reason?: string): Promise<void>;
  destroy(): void;
}
/** One request, one answer. A second answer is ignored; a failed one can be retried until the request expires. */
export function createConsentController(options: { request: ConsentRequest; onApprove: Send; onDeny: Send; now?: () => number }): ConsentController {
  const { request, now = Date.now } = options;
  const deadline = Date.parse(request.expires_at);
  const left = () => Math.max(0, deadline - now());
  let state: ConsentState = { status: left() ? "waiting" : "expired", error: null, remainingMs: left() };
  const listeners = new Set<() => void>();
  let timer: ReturnType<typeof setInterval> | undefined;
  const set = (next: Partial<ConsentState>) => { state = { ...state, ...next }; for (const l of listeners) l(); };
  const open = () => state.status === "waiting" || state.status === "failed";
  const tick = () => {
    if (!open()) return;
    const remainingMs = left();
    set(remainingMs ? { remainingMs } : { remainingMs, status: "expired", error: null });
  };
  const stop = () => { clearInterval(timer); timer = undefined; };
  const answer = async (body: ConsentAnswer, send: Send) => {
    tick();
    if (!open()) return;
    set({ status: "sending", error: null });
    try { await send(body, request); set({ status: body.approved ? "approved" : "denied" }); }
    catch (e) { set({ status: "failed", error: e instanceof Error ? e.message : String(e) }); }
  };
  return {
    getState: () => state,
    subscribe(listener) {
      listeners.add(listener);
      timer ??= setInterval(tick, 1000);
      return () => { listeners.delete(listener); if (!listeners.size) stop(); };
    },
    approve: (o = { id: "once", scope: "once" }) => answer({ approved: true, scope: o.scope, ...(o.duration_seconds ? { duration_seconds: o.duration_seconds } : {}) }, options.onApprove),
    deny: (reason) => answer({ approved: false, ...(reason ? { reason } : {}) }, options.onDeny),
    destroy: () => { stop(); listeners.clear(); },
  };
}

export interface ConsentGrantView { id: string; agent_id: string; action: string; resource_scope: string; kind: string; state?: string; expires_at?: string | null }
export interface ConsentClient {
  pending(): Promise<ConsentRequest[]>;
  resolve(id: string, answer: ConsentAnswer): Promise<void>;
  grants(): Promise<ConsentGrantView[]>;
  revoke(id: string): Promise<void>;
  /** Calls back whenever the set of waiting requests changes. Returns a function that stops watching. */
  watch(onChange: (requests: ConsentRequest[]) => void, options?: { intervalMs?: number; onError?: (e: unknown) => void }): () => void;
}
/** Talks to `governance-os serve`. Use an approver token for the signed-in user, never an agent's token. */
export function createConsentClient(options: { baseUrl: string; token: string; fetch?: typeof fetch }): ConsentClient {
  const call = async (path: string, body?: unknown) => {
    const response = await (options.fetch ?? fetch)(`${options.baseUrl.replace(/\/$/, "")}/v1${path}`, {
      method: body === undefined ? "GET" : "POST", credentials: "omit",
      headers: { Authorization: `Bearer ${options.token}`, ...(body === undefined ? {} : { "Content-Type": "application/json" }) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const data = await response.json().catch(() => null);
    if (!response.ok) throw new Error(data?.message ?? data?.detail ?? `the server answered ${response.status}`);
    return data;
  };
  const pending = (): Promise<ConsentRequest[]> => call("/requests?status=pending");
  return {
    pending,
    resolve: async (id, answer) => { await call(`/requests/${encodeURIComponent(id)}/resolve`, answer); },
    grants: () => call("/grants"),
    revoke: async (id) => { await call(`/grants/${encodeURIComponent(id)}/revoke`, {}); },
    watch(onChange, { intervalMs = 2000, onError } = {}) {
      let [stopped, last] = [false, ""];
      let timer: ReturnType<typeof setTimeout>;
      const poll = async () => {
        try {
          const rows = await pending();
          const key = rows.map((r) => r.id).join();
          if (!stopped && key !== last) { last = key; onChange(rows); }
        } catch (e) { if (!stopped) onError?.(e); }
        if (!stopped) timer = setTimeout(poll, intervalMs);
      };
      void poll();
      return () => { stopped = true; clearTimeout(timer); };
    },
  };
}
