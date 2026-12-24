/** Wrappers for agents and tools. None of them modify the object they are given. */
import { ConfigurationError } from "./errors.js";
import type { Coverage, GovernedResult, Policy, PolicyInput } from "./models.js";
import { parsePolicy, policyJson } from "./policy.js";
import { contexts, type Governance, type ToolSpec } from "./runtime.js";

type Fn = (...args: any[]) => any;
type Permission = NonNullable<PolicyInput["permissions"]>[string];
export type SpecOptions = Partial<Omit<ToolSpec, "tool" | "policy">>;
export interface ToolOptions extends SpecOptions {
  name?: string;
  /** Per operation for a tool object ({ send: "ask" }), or one value for a function. */
  permissions?: Permission | Record<string, Permission>;
  agentId?: string;
  /** Options per method of a tool object. */
  methods?: Record<string, SpecOptions>;
  /** @internal */ requireContext?: boolean;
}
export interface ProtectOptions {
  agentId?: string; name?: string; userId?: string; sessionId?: string; purpose?: string;
  /** Property holding the agent's tools. Default "tools". */
  tools?: string;
  permissions?: Record<string, Permission>;
  toolOptions?: Record<string, Omit<ToolOptions, "agentId" | "requireContext">>;
  /** Method that runs the agent. Default: run, invoke, kickoff or chat. */
  runMethod?: string;
}

const SINGLE = new Set(["run", "invoke", "call", "execute", "func", "handler"]);
const RUN_METHODS = ["run", "invoke", "kickoff", "chat"];
const FIELDS = new Set(["action", "resource", "resourceVersion", "purpose", "consequence", "reversible", "dataShared", "evidence", "sourceType", "timeoutMs", "idempotencyKey", "context"]);
const GOVERNED = new WeakSet<object>();
const SPECS = new WeakMap<object, SpecOptions>();

function checkFields(options: object): void {
  const unknown = Object.keys(options).filter((k) => !FIELDS.has(k));
  if (unknown.length) throw new ConfigurationError(`unknown tool options: ${unknown.join(", ")}`);
}
/** Describe a tool for governance without depending on a Governance instance. Returns the same function. */
export function toolSpec<F extends Fn>(spec: SpecOptions, fn: F): F {
  checkFields(spec);
  SPECS.set(fn, spec);
  return fn;
}
const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null;
const nameOf = (tool: unknown, given?: string): string => {
  if (given) return given;
  const own = isObject(tool) || typeof tool === "function" ? (tool as { name?: unknown }).name : undefined;
  return typeof own === "string" && own ? own : (isObject(tool) && tool.constructor?.name) || "tool";
};

function toolPolicy(name: string, permissions: ToolOptions["permissions"], actionFor: (op: string) => string): Policy | null {
  if (permissions === undefined) return null;
  const map = typeof permissions === "string" || "effect" in permissions ? { "*": permissions as Permission } : (permissions as Record<string, Permission>);
  return parsePolicy({ id: `tool:${name}`, level: "tool", permissions: Object.fromEntries(Object.entries(map).map(([op, v]) => [op === "*" ? "*" : actionFor(op), v])) });
}

export function protectTool<T>(gov: Governance, tool: T, options: ToolOptions = {}): T {
  if (typeof tool !== "function" && !isObject(tool)) throw new ConfigurationError(`${typeof tool} is not a tool`);
  if (GOVERNED.has(tool as object)) throw new ConfigurationError(`${nameOf(tool, options.name)} is already protected`);
  const adapter = gov.adapters.find((a) => a.matches(tool));
  if (adapter) return adapter.wrap(gov, tool, options) as T;
  const { name: given, permissions, agentId, methods = {}, requireContext, ...rest } = options;
  const name = nameOf(tool, given);
  checkFields(rest);
  Object.values(methods).forEach(checkFields);
  const govern = (spec: ToolSpec, fn: Fn): Fn => {
    const wrapped = (...args: unknown[]) => gov.execute(spec, fn, args, { agentId, requireContext });
    Object.defineProperty(wrapped, "name", { value: fn.name || spec.tool });
    GOVERNED.add(wrapped);
    return wrapped;
  };
  if (typeof tool === "function") {
    const merged = { ...SPECS.get(tool), ...rest };
    const action = merged.action ?? name;
    return govern({ ...merged, tool: name, action, policy: toolPolicy(name, permissions, () => action) }, tool as unknown as Fn) as T;
  }

  const target = tool as Record<string, unknown>;
  const base = rest.action ?? name;
  const actionFor = (op: string) => (SINGLE.has(op) ? base : `${base}.${op}`);
  if (permissions && typeof permissions === "object" && !("effect" in permissions)) {
    const absent = Object.keys(permissions).filter((op) => !op.includes("*") && typeof target[op] !== "function");
    if (absent.length) throw new ConfigurationError(`${name} has no operation named ${absent.join(", ")}`);
  }
  const policy = toolPolicy(name, permissions, actionFor);
  const cache = new Map<string, unknown>();
  const hidden = (key: string | symbol): boolean => typeof key === "symbol" || key.startsWith("_") || target[key] === (Object.prototype as any)[key] && key in Object.prototype || key === "constructor";
  const read = (key: string | symbol): unknown => {
    if (hidden(key)) return undefined;
    const op = key as string;
    const value = target[op];
    if (typeof value !== "function") return value;
    if (!cache.has(op)) {
      const { action, ...own } = { ...rest, ...SPECS.get(value), ...methods[op] };
      const explicit = methods[op]?.action ?? SPECS.get(value)?.action ?? (SINGLE.has(op) ? action : undefined);
      cache.set(op, govern({ ...own, tool: name, action: explicit ?? actionFor(op), policy }, async (...args) => {
        const out: unknown = await (value as Fn).apply(target, args);
        return out === target ? proxy : out; // chaining must not hand back the unprotected object
      }));
    }
    return cache.get(op);
  };
  // The proxy's own target is empty, so nothing in it leads back to the unprotected object.
  const refuse = () => { throw new TypeError("a protected tool cannot be modified"); };
  const proxy: object = new Proxy(Object.create(null) as object, {
    get: (_, key) => read(key),
    has: (_, key) => !hidden(key) && key in target,
    ownKeys: () => Object.keys(target).filter((k) => !hidden(k)),
    getOwnPropertyDescriptor: (_, key) => (!hidden(key) && Object.hasOwn(target, key) ? { value: read(key), enumerable: true, configurable: true, writable: true } : undefined),
    set: refuse, defineProperty: refuse, deleteProperty: refuse, setPrototypeOf: refuse,
  });
  GOVERNED.add(proxy);
  return proxy as T;
}

type RunOf<A> = A extends { run: infer F extends Fn } ? F : A extends { invoke: infer F extends Fn } ? F : A extends Fn ? A : Fn;

/** Runs the agent with governed tools and returns a GovernedResult. */
export class ProtectedAgent<A extends object = object> {
  readonly #gov: Governance;
  readonly #agent: object;
  readonly #method: string | null;
  readonly #identity: { userId?: string; sessionId?: string; purpose?: string };
  /** @internal */
  constructor(gov: Governance, agent: object, readonly agentId: string, method: string | null, readonly coverage: Coverage, identity: { userId?: string; sessionId?: string; purpose?: string }) {
    [this.#gov, this.#agent, this.#method, this.#identity] = [gov, agent, method, identity];
  }
  /** The same protected agent acting for a particular user or session. */
  forUser(userId?: string, sessionId?: string, purpose?: string): ProtectedAgent<A> {
    const old = this.#identity;
    return new ProtectedAgent<A>(this.#gov, this.#agent, this.agentId, this.#method, this.coverage, { userId: userId ?? old.userId, sessionId: sessionId ?? old.sessionId, purpose: purpose ?? old.purpose });
  }
  async #govern<T>(fn: () => T | Promise<T>): Promise<GovernedResult<T>> {
    const ctx = this.#gov.newContext({ agentId: this.agentId, ...this.#identity });
    this.#gov.ensureStarted(ctx);
    let output: T;
    try { output = await contexts.run(ctx, fn); } catch (e) { await this.#gov.failExecution(ctx, e); throw e; }
    if (isObject(output) && Symbol.asyncIterator in output) ctx.warn("The agent returned a stream. Its content is not examined.");
    return this.#gov.finishRun(ctx, output, this.coverage);
  }
  /** Run the agent. */
  run(...args: Parameters<RunOf<A>>): Promise<GovernedResult<Awaited<ReturnType<RunOf<A>>>>> {
    return this.#govern(() => (this.#method === null ? (this.#agent as unknown as Fn)(...args) : (this.#agent as Record<string, Fn>)[this.#method]!(...args)));
  }
  /** Run any other method of the agent as a governed execution. */
  call(method: keyof A & string, ...args: unknown[]): Promise<GovernedResult<unknown>> {
    return this.#govern(() => (this.#agent as Record<string, Fn>)[method]!(...args));
  }
}

export function protect<A extends object>(gov: Governance, agent: A, options: ProtectOptions): ProtectedAgent<A> {
  if (agent instanceof ProtectedAgent) throw new ConfigurationError("this agent is already protected");
  const source = agent as Record<string, unknown>;
  const property = options.tools ?? "tools";
  const label = options.name ?? (typeof source.name === "string" && source.name ? source.name : null);
  const agentId = options.agentId ?? label ?? agent.constructor?.name ?? "agent";
  const coverage: Coverage = { protected: [], unprotected: [], notes: [] };
  const method = options.runMethod ?? RUN_METHODS.find((m) => typeof source[m] === "function") ?? null;
  const toolOptions = new Map(Object.entries(options.toolOptions ?? {}));
  const found = typeof agent === "function" ? undefined : source[property];
  if (options.tools && !found) throw new ConfigurationError(`the agent has no property ${options.tools}`);

  let target: object = agent;
  if (found) {
    const wrap = (tool: unknown, given?: string): unknown => {
      const name = nameOf(tool, given);
      if ((typeof tool === "function" || isObject(tool)) && GOVERNED.has(tool as object)) { coverage.protected.push(`${name} (already protected)`); return tool; }
      if (typeof tool !== "function" && !isObject(tool)) { coverage.unprotected.push(`${name}: not a callable tool`); return tool; }
      const own = toolOptions.get(name) ?? {};
      toolOptions.delete(name);
      if (options.permissions && own.permissions) throw new ConfigurationError(`give permissions for ${name} once, either on the agent or on the tool`);
      const governed = protectTool(gov, tool, { ...own, name: given ?? own.name, agentId, requireContext: true });
      coverage.protected.push(name);
      return governed;
    };
    if (!Array.isArray(found) && !isObject(found)) throw new ConfigurationError(`agent.${property} must be an object or array of tools; protect them individually with protectTool`);
    if (found instanceof Map || found instanceof Set) throw new ConfigurationError(`agent.${property} is a ${found.constructor.name}; protect its tools with protectTool and build the agent with them`);
    const replacement = Array.isArray(found) ? found.map((t) => wrap(t)) : Object.fromEntries(Object.entries(found).map(([k, v]) => [k, wrap(v, k)]));
    target = Object.create(Object.getPrototypeOf(agent), { ...Object.getOwnPropertyDescriptors(agent), [property]: { value: replacement, enumerable: true, configurable: true, writable: true } }) as object;
    coverage.notes.push("If a tool is a closure over the original agent, other tools it reaches through that agent are not governed.");
  } else {
    coverage.notes.push("No tools were found, so no tool calls are governed. Only the final output is examined.");
    gov.log(`${agentId} has no discoverable tools; its tool calls, if any, are NOT governed`);
  }
  if (toolOptions.size) throw new ConfigurationError(`toolOptions names tools the agent does not have: ${[...toolOptions.keys()].join(", ")}`);
  if (typeof agent !== "function") for (const [key, value] of Object.entries(source)) {
    if (key !== property && key !== method && (typeof value === "function" || (isObject(value) && isObject(value.tools)))) coverage.unprotected.push(`agent.${key}: callable directly, bypassing governance`);
  }
  coverage.notes.push("Network calls, closures and objects the agent uses without its tool list are not visible here.");
  if (method === null ? typeof agent !== "function" : typeof source[method] !== "function") throw new ConfigurationError("no run method found; pass runMethod");
  if (options.permissions) gov.policy.addCodePolicy(parsePolicy({ id: `agent-code:${agentId}`, level: "tool", agent: agentId, permissions: options.permissions }));
  gov.agentNames.set(agentId, label ?? agentId);
  gov.storage.putDoc("agents", agentId, { id: agentId, name: label ?? agentId, type: agent.constructor?.name ?? "object", sdk: "typescript", modules: gov.modules, coverage, code_policies: gov.policy.codePolicies.map(policyJson) });
  return new ProtectedAgent<A>(gov, target, agentId, method, coverage, { userId: options.userId, sessionId: options.sessionId, purpose: options.purpose });
}
