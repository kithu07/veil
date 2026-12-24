/**
 * Plugin contract, registry and process isolation. The wire protocol is shared with Python, so a plugin written in
 * either language works with both SDKs. Process isolation is not an OS sandbox: the child runs as the same user.
 */
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { tmpdir } from "node:os";
import { createInterface } from "node:readline";
import { z } from "zod";
import { isPlain, type Json } from "./canonical.js";
import { PluginError } from "./errors.js";

export const PLUGIN_API_VERSION = "1.0";
export const CAPABILITIES = {
  decide: "may make a decision stricter",
  "args.read": "receives redacted tool arguments",
  "output.read": "receives redacted tool results",
  "evidence.read": "receives captured source text",
  "evidence.write": "may add evidence, labelled with the plugin's id",
  "events.write": "may add audit events, labelled with the plugin's id",
  verify: "may assess claims",
} as const;
export type Capability = keyof typeof CAPABILITIES;
const capability = z.enum(Object.keys(CAPABILITIES) as [Capability, ...Capability[]]);
export const HOOKS = ["before_execution", "after_execution", "collect_evidence", "verify_claims"] as const;
export type HookName = (typeof HOOKS)[number];
const HOOK_CAPABILITY: Record<HookName, Capability> = {
  before_execution: "decide", after_execution: "events.write", collect_evidence: "evidence.write", verify_claims: "verify" };

export const PluginManifestSchema = z.strictObject({
  id: z.string().regex(/^[a-z0-9][a-z0-9._-]{1,63}$/), name: z.string(), version: z.string().regex(/^\d+\.\d+\.\d+(?:[-+].+)?$/),
  description: z.string().default(""), api_version: z.string().default(PLUGIN_API_VERSION),
  category: z.enum(["agent_adapter", "tool_adapter", "evidence_source", "policy", "verification", "consent_interface"]),
  required_capabilities: z.array(capability).default([]), optional_capabilities: z.array(capability).default([]),
  config_schema: z.record(z.string(), z.any()).default({}), dependencies: z.record(z.string(), z.string()).default({}), hooks: z.array(z.string()).default([]),
});
export type PluginManifest = z.output<typeof PluginManifestSchema>;

type Hook = (payload: any) => unknown;
/** Hooks take and return plain JSON. See docs/plugins for each payload. */
export interface GovernancePlugin extends Partial<Record<HookName, Hook>> {
  manifest: z.input<typeof PluginManifestSchema>;
  initialize?(config: Record<string, Json>): unknown;
  shutdown?(): unknown;
}

type Schema = Record<string, any>;
/** The JSON Schema subset plugins may use: type, properties, required, additionalProperties, enum, items. */
export function checkConfig(schema: Schema, value: any, path = "config"): void {
  const kinds: Record<string, (v: unknown) => boolean> = {
    object: isPlain, array: Array.isArray, string: (v) => typeof v === "string", boolean: (v) => typeof v === "boolean",
    integer: Number.isInteger, number: (v) => typeof v === "number" };
  if (schema.type && !kinds[schema.type]?.(value)) throw new PluginError(`${path} must be of type ${schema.type}`);
  if (schema.enum && !schema.enum.includes(value)) throw new PluginError(`${path} must be one of ${JSON.stringify(schema.enum)}`);
  if (isPlain(value)) {
    for (const name of schema.required ?? []) if (!Object.hasOwn(value, name)) throw new PluginError(`${path}.${name} is required`);
    for (const [k, v] of Object.entries(value)) {
      if (Object.hasOwn(schema.properties ?? {}, k)) checkConfig(schema.properties[k], v, `${path}.${k}`);
      else if (schema.additionalProperties === false) throw new PluginError(`${path}.${k} is not a known setting`);
    }
  }
  if (Array.isArray(value) && schema.items) value.forEach((v, i) => checkConfig(schema.items, v, `${path}[${i}]`));
}

const parts = (v: string): number[] => [...(v.match(/\d+/g) ?? []).slice(0, 3).map(Number), 0, 0, 0].slice(0, 3);
export function satisfies(version: string, spec: string): boolean {
  return spec.split(",").map((s) => s.trim()).filter(Boolean).every((part) => {
    const m = /^(>=|<=|==|>|<)?\s*([\d.]+)$/.exec(part);
    if (!m) throw new PluginError(`unsupported version requirement ${spec}`);
    const [a, b] = [parts(version), parts(m[2]!)];
    const diff = a.map((x, i) => x - b[i]!).find((d) => d !== 0) ?? 0;
    return { ">=": diff >= 0, "<=": diff <= 0, ">": diff > 0, "<": diff < 0, "==": diff === 0 }[m[1] ?? "=="]!;
  });
}

const MAX_RESTARTS = 3;
const MAX_REPLY = 4_000_000;

/** Runs a plugin command in a child process, speaking JSON lines. Create with `await ProcessPlugin.start([...])`. */
export class ProcessPlugin implements GovernancePlugin {
  manifest!: PluginManifest;
  before_execution?: Hook; after_execution?: Hook; collect_evidence?: Hook; verify_claims?: Hook;
  #child: ChildProcessWithoutNullStreams | null = null;
  #waiting: { id: number; resolve: (v: unknown) => void; reject: (e: Error) => void } | null = null;
  #queue: Promise<unknown> = Promise.resolve();
  #seq = 0;
  #starts = 0;
  #closed = false;
  #config: Record<string, Json> | null = null;

  private constructor(private readonly command: string[], public timeoutMs: number, private readonly env: Record<string, string>) {}

  static async start(command: string[], options: { timeoutMs?: number; env?: Record<string, string> } = {}): Promise<ProcessPlugin> {
    const plugin = new ProcessPlugin(command, options.timeoutMs ?? 5000, options.env ?? {});
    try {
      const parsed = PluginManifestSchema.safeParse(await plugin.#send("manifest", null));
      if (!parsed.success) throw new PluginError(`plugin sent an invalid manifest: ${z.prettifyError(parsed.error)}`);
      plugin.manifest = parsed.data;
    } catch (e) { plugin.shutdown(); throw e; }
    for (const hook of HOOKS) if (plugin.manifest.hooks.includes(hook)) plugin[hook] = (payload) => plugin.#send(hook, payload);
    return plugin;
  }

  #kill(reason: string): void {
    const [child, waiting] = [this.#child, this.#waiting];
    this.#child = this.#waiting = null;
    child?.kill("SIGKILL");
    waiting?.reject(new PluginError(reason));
  }
  #spawn(): void {
    if (this.#closed) throw new PluginError("plugin has been shut down");
    if (this.#starts++ > MAX_RESTARTS) throw new PluginError("plugin crashed too many times and will not be restarted");
    // The parent environment often holds credentials, so only what is needed to start is passed.
    const env = Object.fromEntries(["PATH", "SYSTEMROOT", "LANG"].flatMap((k) => (process.env[k] ? [[k, process.env[k]!]] : [])));
    const child = spawn(this.command[0]!, this.command.slice(1), { env: { ...env, ...this.env }, cwd: tmpdir(), stdio: ["pipe", "pipe", "ignore"] }) as unknown as ChildProcessWithoutNullStreams;
    this.#child = child;
    const stopped = () => { if (this.#child === child) this.#kill("plugin stopped unexpectedly"); };
    child.on("error", stopped).on("exit", stopped);
    child.stdin.on("error", stopped);
    let size = 0;
    child.stdout.on("data", (c: Buffer) => { size = c.includes(10) ? 0 : size + c.length; if (size > MAX_REPLY) stopped(); });
    createInterface({ input: child.stdout }).on("line", (line) => {
      if (this.#child !== child || !this.#waiting) return;
      let reply: { id?: unknown; result?: unknown; error?: unknown };
      try { reply = JSON.parse(line); } catch { reply = {}; }
      if (reply?.id !== this.#waiting.id) return this.#kill("plugin sent a malformed reply");
      const { resolve, reject } = this.#waiting;
      this.#waiting = null;
      if (reply.error) reject(new PluginError(`plugin reported: ${String(reply.error).slice(0, 300)}`)); else resolve(reply.result ?? null);
    });
    child.unref();
    for (const s of [child.stdin, child.stdout]) (s as unknown as { unref?: () => void }).unref?.();
  }
  async #exchange(method: string, params: unknown): Promise<unknown> {
    if (!this.#child) {
      this.#spawn();
      if (this.#config && method !== "initialize") await this.#exchange("initialize", this.#config);
    }
    const id = ++this.#seq;
    let timer: NodeJS.Timeout | undefined;
    try {
      return await new Promise((resolve, reject) => {
        this.#waiting = { id, resolve, reject };
        timer = setTimeout(() => this.#kill(`plugin did not answer ${method} within ${this.timeoutMs}ms`), this.timeoutMs);
        this.#child!.stdin.write(JSON.stringify({ id, method, params }) + "\n");
      });
    } finally { clearTimeout(timer); }
  }
  #send(method: string, params: unknown): Promise<unknown> {
    const next = this.#queue.then(() => this.#exchange(method, params));
    this.#queue = next.catch(() => {});
    return next;
  }
  async initialize(config: Record<string, Json>): Promise<void> { this.#config = config; await this.#send("initialize", config); }
  shutdown(): void { this.#closed = true; this.#kill("plugin has been shut down"); }
}

/** Child-process side: end a plugin file with `servePlugin(plugin)`. */
export function servePlugin(plugin: GovernancePlugin): void {
  const write = process.stdout.write.bind(process.stdout);
  console.log = console.info = console.error; // stray logging must not corrupt the protocol
  createInterface({ input: process.stdin }).on("line", async (line) => {
    const { id, method, params } = JSON.parse(line) as { id: number; method: string; params: any };
    try {
      let result: unknown = null;
      if (method === "manifest") result = PluginManifestSchema.parse({ ...plugin.manifest, hooks: implementedHooks(plugin) });
      else if (method === "initialize") await plugin.initialize?.(params ?? {});
      else if ((HOOKS as readonly string[]).includes(method)) result = await plugin[method as HookName]!(params);
      else throw new Error(`unknown method ${method}`);
      write(JSON.stringify({ id, result: result ?? null }) + "\n");
    } catch (e) { write(JSON.stringify({ id, error: String(e) }) + "\n"); }
  });
}
const implementedHooks = (p: GovernancePlugin): HookName[] => HOOKS.filter((h) => typeof p[h] === "function");

export interface RegisteredPlugin { plugin: GovernancePlugin; manifest: PluginManifest; granted: Capability[]; hooks: HookName[]; isolated: boolean; lastError: string | null }

export class PluginRegistry {
  readonly #items = new Map<string, RegisteredPlugin>();
  constructor(private readonly onChange: (item: RegisteredPlugin, active: boolean) => void, private readonly enabled: (id: string) => boolean) {}

  async register(plugin: GovernancePlugin, options: { trusted?: boolean; grant?: Capability[]; config?: Record<string, Json> } = {}): Promise<PluginManifest> {
    const isolated = plugin instanceof ProcessPlugin;
    if (!isolated && !options.trusted)
      throw new PluginError("an in-process plugin can read everything this process can. Pass trusted: true if you have reviewed it, or run it isolated with ProcessPlugin.start([...])");
    const parsed = PluginManifestSchema.safeParse(plugin.manifest);
    if (!parsed.success) throw new PluginError(`invalid plugin manifest: ${z.prettifyError(parsed.error)}`);
    const manifest = parsed.data;
    const grant = options.grant ?? [];
    if (manifest.api_version.split(".")[0] !== PLUGIN_API_VERSION.split(".")[0])
      throw new PluginError(`plugin ${manifest.id} targets plugin API ${manifest.api_version}; this SDK provides ${PLUGIN_API_VERSION}`);
    if (this.#items.has(manifest.id)) throw new PluginError(`plugin ${manifest.id} is already registered`);
    const missing = manifest.required_capabilities.filter((c) => !grant.includes(c));
    if (missing.length) throw new PluginError(`plugin ${manifest.id} needs capabilities you have not granted: ${missing.map((c) => `${c} (${CAPABILITIES[c]})`).join("; ")}`);
    const extra = grant.filter((c) => !manifest.required_capabilities.includes(c) && !manifest.optional_capabilities.includes(c));
    if (extra.length) throw new PluginError(`plugin ${manifest.id} did not request: ${extra.join(", ")}`);
    for (const [dep, spec] of Object.entries(manifest.dependencies)) {
      const found = this.#items.get(dep);
      if (!found || !satisfies(found.manifest.version, spec)) throw new PluginError(`plugin ${manifest.id} needs plugin ${dep} ${spec} to be registered first`);
    }
    checkConfig(manifest.config_schema, options.config ?? {});
    try { await plugin.initialize?.(options.config ?? {}); } catch (e) {
      throw e instanceof PluginError ? e : new PluginError(`plugin ${manifest.id} failed to initialise: ${String(e)}`, { cause: e });
    }
    const hooks = (isolated ? HOOKS.filter((h) => manifest.hooks.includes(h)) : implementedHooks(plugin)).filter((h) => grant.includes(HOOK_CAPABILITY[h]));
    const item: RegisteredPlugin = { plugin, manifest, granted: [...grant].sort(), hooks, isolated, lastError: null };
    this.#items.set(manifest.id, item);
    this.onChange(item, true);
    return manifest;
  }
  withHook(hook: HookName): RegisteredPlugin[] { return [...this.#items.values()].filter((i) => i.hooks.includes(hook) && this.enabled(i.manifest.id)); }

  async call(item: RegisteredPlugin, hook: HookName, payload: unknown): Promise<unknown> {
    const note = (message: string | null) => {
      if (item.lastError === message) return;
      item.lastError = message;
      try { this.onChange(item, true); } catch { /* health reporting must not change the outcome */ }
    };
    try {
      const result = await item.plugin[hook]!(payload);
      note(null);
      return result;
    } catch (e) {
      const message = e instanceof PluginError ? e.message : String(e);
      note(message);
      throw new PluginError(`plugin ${item.manifest.id} failed in ${hook}: ${message}`, { cause: e });
    }
  }
  async remove(id: string): Promise<void> {
    const item = this.#items.get(id);
    if (!item) throw new PluginError(`plugin ${id} is not registered`);
    this.#items.delete(id);
    try { await item.plugin.shutdown?.(); } finally { this.onChange(item, false); }
  }
  async close(): Promise<void> {
    for (const item of this.#items.values()) try { await item.plugin.shutdown?.(); } catch { /* shutting down anyway */ }
    this.#items.clear();
  }
}
