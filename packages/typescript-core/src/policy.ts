/** Deterministic policy evaluation. Precedence is specified in docs/architecture/architecture.md. */
import { z } from "zod";
import { DEFAULTS, canonicalJson, parseTime, sha256Hex } from "./canonical.js";
import { GovernanceError, PolicyValidationError } from "./errors.js";
import { LEVELS, PolicySchema, RISKS, compileRules, type Decision, type Effect, type GovernanceRequest, type Policy, type PolicyInput, type PolicyRule, type Risk } from "./models.js";
import type { Keyring } from "./security.js";
import type { Storage } from "./storage.js";

const DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"] as const;
const SEVERITY = { allow: 0, ask: 1, deny: 2 };
const cache = new Map<string, RegExp>();

/** `*` matches any run of characters, including '/' and '.'. Everything else is literal. */
export function globMatch(glob: string, value: string): boolean {
  if (glob === "*") return true;
  let re = cache.get(glob);
  if (!re) {
    if (cache.size > 4096) cache.clear();
    cache.set(glob, (re = new RegExp(`^${glob.split("*").map((p) => p.replace(/[.*+?^${}()|[\]\\/-]/g, "\\$&")).join(".*")}$`, "s")));
  }
  return re.test(value);
}
const identity = (pattern: string | null, value: string | null): boolean => pattern === null || (value !== null && globMatch(pattern, value));

function inWindow(rule: PolicyRule, now: Date): boolean {
  if (rule.not_before && now < parseTime(rule.not_before)) return false;
  if (rule.expires_at && now >= parseTime(rule.expires_at)) return false;
  if (!rule.time) return true;
  const parts = new Intl.DateTimeFormat("en-GB", { timeZone: rule.time.timezone, weekday: "short", hour: "2-digit", minute: "2-digit", hourCycle: "h23" }).formatToParts(now);
  const get = (type: string) => parts.find((p) => p.type === type)!.value;
  const clock = `${get("hour")}:${get("minute")}`;
  let day = DAYS.indexOf(get("weekday").toLowerCase().slice(0, 3) as (typeof DAYS)[number]);
  const { start, end, days } = rule.time;
  let inside: boolean;
  if (start <= end) inside = start <= clock && clock < end;
  else { // crosses midnight; the early-morning part belongs to the day the window opened
    inside = clock >= start || clock < end;
    if (clock < end) day = (day + 6) % 7;
  }
  return inside && (days === null || days.includes(DAYS[day]!));
}

const specificity = (r: PolicyRule): number[] => [
  r.action.includes("*") ? 0 : 1, r.action.replaceAll("*", "").length, r.resource.includes("*") ? 0 : 1, r.resource.replaceAll("*", "").length,
  [r.user, r.agent, r.session].filter((x) => x !== null).length,
];
type Match = [Policy, PolicyRule];
function best(matches: Match[]): Match {
  const key = ([, r]: Match) => [...specificity(r), r.effect === "ask" ? 1 : 0];
  return matches.reduce((a, b) => {
    const [x, y] = [key(a), key(b)];
    for (let i = 0; i < x.length; i++) if (x[i] !== y[i]) return y[i]! > x[i]! ? b : a;
    return a;
  });
}

export function evaluate(policies: Iterable<Policy>, req: GovernanceRequest, now = new Date()): { effect: Effect; reason: string; matched: string[]; threshold: Risk | null } {
  const applicable = [...policies].filter((p) => identity(p.user, req.user_id) && identity(p.agent, req.agent_id) && identity(p.session, req.session_id));
  const threshold = applicable.map((p) => p.require_approval_at).filter((r) => r !== null).sort((a, b) => RISKS.indexOf(a) - RISKS.indexOf(b))[0] ?? null;
  const order = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
  const matches: Match[] = applicable.flatMap((p) => compileRules(p).filter((r) =>
    globMatch(r.action, req.action) && globMatch(r.resource, req.resource) && identity(r.user, req.user_id) && identity(r.agent, req.agent_id)
    && identity(r.session, req.session_id) && inWindow(r, now)).map((r): Match => [p, r]))
    .sort((a, b) => order(a[0].id, b[0].id) || order(a[1].id ?? "", b[1].id ?? ""));
  const result = ([p, r]: Match, matched = [`${p.id}#${r.id}`]) => ({
    effect: r.effect.toUpperCase() as Effect, reason: r.reason ?? `${r.effect} by rule '${r.id}' in policy '${p.id}'`, matched, threshold,
  });
  const orgDeny = matches.find(([p, r]) => p.level === "organization" && r.effect === "deny");
  if (orgDeny) return result(orgDeny);
  const overrides = matches.filter(([, r]) => r.override);
  if (overrides.length) return result(best(overrides));
  const deny = matches.find(([, r]) => r.effect === "deny");
  if (deny) return result(deny);
  const winners = LEVELS.map((level) => matches.filter(([p]) => p.level === level)).filter((g) => g.length).map(best);
  if (winners.length) return result(winners.find(([, r]) => r.effect === "ask") ?? winners[0]!, winners.map(([p, r]) => `${p.id}#${r.id}`));
  const defaults = applicable.filter((p) => p.default !== null);
  if (defaults.length) {
    const p = defaults.reduce((a, b) => (SEVERITY[b.default!] > SEVERITY[a.default!] ? b : a));
    return { effect: p.default!.toUpperCase() as Effect, reason: `no rule matches; default of policy '${p.id}'`, matched: [`${p.id}#default`], threshold };
  }
  return { effect: "ASK", reason: "no policy covers this action, so it needs approval", matched: [], threshold };
}

/** Classifies operations. A score can only ever add a requirement for approval. */
export class RiskEngine {
  readonly #rules: Array<{ pattern: string; level: Risk }>;
  readonly #default: Risk;
  constructor(rules: Iterable<{ pattern: string; level: string }> = []) {
    const parse = (v: string): Risk => {
      const risk = v.toUpperCase() as Risk;
      if (!RISKS.includes(risk)) throw new PolicyValidationError(`unknown risk level ${v}`);
      return risk;
    };
    this.#rules = [...rules, ...DEFAULTS.risk].map((r) => ({ pattern: r.pattern, level: parse(r.level) }));
    this.#default = parse(DEFAULTS.risk_default);
  }
  assess(req: GovernanceRequest): Risk {
    const name = req.action.toLowerCase();
    const level = this.#rules.find((r) => globMatch(r.pattern, name))?.level ?? this.#default;
    const broad = req.reversible === false || (typeof req.context.item_count === "number" && req.context.item_count > 100);
    return broad && RISKS.indexOf(level) < RISKS.indexOf("HIGH") ? "HIGH" : level;
  }
}

export function parsePolicy(value: unknown): Policy {
  const out = PolicySchema.safeParse(value);
  if (!out.success) throw new PolicyValidationError(`invalid policy: ${z.prettifyError(out.error)}`);
  return out.data;
}
const stripNulls = (v: unknown): unknown => Array.isArray(v) ? v.map(stripNulls)
  : v && typeof v === "object" ? Object.fromEntries(Object.entries(v).filter(([, x]) => x !== null && x !== undefined).map(([k, x]) => [k, stripNulls(x)])) : v;
export const policyJson = (p: Policy): PolicyInput => stripNulls(p) as PolicyInput;

export class PolicyEngine {
  #cache: { key: string; policies: Policy[]; version: string } | null = null;
  codePolicies: Policy[];
  constructor(private readonly storage: Storage, private readonly keyring: Keyring, code: Policy[], readonly risk: RiskEngine) { this.codePolicies = code; }

  addCodePolicy(policy: Policy): void {
    if (this.codePolicies.some((p) => canonicalJson(p) === canonicalJson(policy))) return;
    this.codePolicies = [...this.codePolicies, policy];
    this.#cache = null;
  }
  #digest(): string { return canonicalJson(this.storage.policyRows().map((r) => [r.id, sha256Hex(r.body), r.version])); }
  #seal(): void { this.storage.setMeta("policy_set_mac", this.keyring.mac("policy-set", this.#digest())); this.#cache = null; }

  load(): { policies: Policy[]; version: string } {
    const rows = this.storage.policyRows();
    const mac = this.storage.getMeta("policy_set_mac");
    const key = JSON.stringify([rows, mac]);
    if (this.#cache?.key === key) return this.#cache;
    if ((rows.length || mac) && !this.keyring.check("policy-set", canonicalJson(rows.map((r) => [r.id, sha256Hex(r.body), r.version])), mac))
      throw new GovernanceError("stored policies fail their integrity check (edited outside the SDK, or the key file does not belong to this database)");
    const policies = [...this.codePolicies, ...rows.map((r) => parsePolicy(JSON.parse(r.body)))];
    this.#cache = { key, policies, version: sha256Hex(canonicalJson(policies.map(policyJson))).slice(0, 12) };
    return this.#cache;
  }

  evaluate(req: GovernanceRequest, toolPolicy: Policy | null = null): Decision {
    let risk: Risk = "CRITICAL";
    try {
      risk = this.risk.assess(req);
      const { policies, version } = this.load();
      let { effect, reason, matched, threshold } = evaluate(toolPolicy ? [...policies, toolPolicy] : policies, req);
      if (effect === "ALLOW" && threshold && RISKS.indexOf(risk) >= RISKS.indexOf(threshold))
        [effect, reason] = ["ASK", `${risk} risk actions need approval (${reason})`];
      return { effect, reason, risk, matched, policy_version: version, grant_id: null, source: "policy" };
    } catch (e) {
      return { effect: "INDETERMINATE", reason: `policy could not be evaluated: ${e instanceof GovernanceError ? e.message : (e as Error).name}`, risk, matched: [], policy_version: null, grant_id: null, source: "policy" };
    }
  }
  put(policy: Policy, actor: string): number {
    return this.storage.transaction(() => {
      this.#cache = null;
      this.load(); // refuse to re-seal a set that has been tampered with
      const version = (this.storage.policyRows().find((r) => r.id === policy.id)?.version ?? 0) + 1;
      this.storage.putPolicy({ id: policy.id, body: canonicalJson(policyJson(policy)), version }, actor);
      this.#seal();
      return version;
    });
  }
  delete(id: string): boolean {
    return this.storage.transaction(() => {
      this.#cache = null;
      this.load();
      const found = this.storage.deletePolicy(id);
      this.#seal();
      return found;
    });
  }
}
