import { describe, expect, it } from "vitest";
import { ProcessPlugin, renderText, verifyReceipt, type GovernancePlugin } from "../src/index.js";
import { ROOT, failure, make, types } from "./helpers.js";

const FACT = "Mount Everest is 8,849 metres tall.";
const allow = { id: "p", permissions: { "*": "allow" as const } };
const researcher = (output: unknown, extra: object = {}) => ({
  name: "researcher", tools: { read: async (_: { id: string }) => ({ url: "https://a.test/e", title: "Everest", content: `${FACT} It is in Nepal.` }), ...extra } as Record<string, any>,
  async run(_q?: string) { await this.tools.read!({ id: "e" }); return output; },
});

describe("proof", () => {
  it("links claims to what was actually retrieved", async () => {
    const gov = make({ policy: allow, signReceipts: true });
    const r = await gov.protect(researcher(`${FACT} [source](https://a.test/e) Everest was first climbed by robots in 1801. See https://invented.test/x`)).run("q");
    const receipt = r.receipt!;
    expect(receipt.claims.map((c) => c.status)).toEqual(["SUPPORTED", "INSUFFICIENT_EVIDENCE"]);
    expect(receipt.claims[0]!.evidence_ids).toEqual([r.evidence[0]!.id]);
    expect(receipt.citations.find((c) => c.url.includes("invented"))!.issue).toMatch(/never retrieved/);
    expect(verifyReceipt(receipt, gov.keyring.publicKey().publicKey).signatureValid).toBe(true);
    expect(verifyReceipt({ ...receipt, summary: { ...receipt.summary, supported: 9 } }).hashValid).toBe(false);
    expect(gov.getReceipt(receipt.receipt_id)).toEqual(receipt);
    expect(renderText(receipt)).toContain("1 supported");
    expect(types(gov, r.auditId)).toEqual(expect.arrayContaining(["SOURCE_RETRIEVED", "CLAIM_VERIFIED", "RECEIPT_CREATED", "AGENT_FINISHED"]));
    expect(receipt.provenance.edges).toContainEqual({ from: r.evidence[0]!.id, to: receipt.claims[0]!.claim_id, kind: "supports" });
  });
  it.each([["consent" as const], ["proof" as const]])("%s works alone with the same agent", async (only) => {
    const gov = make({ modules: [only], policy: allow });
    const r = await gov.protect(researcher(FACT)).run();
    expect(r.output).toBe(FACT);
    expect(r.receipt === null).toBe(only === "consent");
    expect(types(gov, r.auditId).includes("POLICY_EVALUATED")).toBe(only === "consent");
  });
  it("does not modify the agent and reports what it cannot cover", async () => {
    const gov = make({ policy: allow });
    const agent = { ...researcher(FACT), helper: () => 1 };
    const before = agent.tools.read;
    const wrapped = gov.protect(agent);
    expect(agent.tools.read).toBe(before);
    expect(wrapped.coverage.protected).toEqual(["read"]);
    expect(wrapped.coverage.unprotected).toEqual(["agent.helper: callable directly, bypassing governance"]);
    expect(gov.protect(Object.assign(() => "x", {})).coverage.notes[0]).toMatch(/no tool calls are governed/);
    expect(() => gov.protect({ tools: new Map() } as any)).toThrow(/Map/);
    expect(() => gov.protect({ tools: {} })).toThrow(/run method/);
  });
  it("reports proof failures instead of hiding them", async () => {
    const gov = make({ policy: allow, verifier: { name: "bad", verify: () => { throw new Error("x"); } } });
    const r = await gov.protect(researcher(FACT)).run();
    expect(r.receipt!.claims[0]!.status).toBe("NOT_CHECKED");
    expect(r.receipt!.limitations.join()).toMatch(/verification failed/);
    const stream = make({ policy: allow });
    const s = await stream.protect({ tools: { t: async function* () { yield 1; } }, async run() { await (this as any).tools.t(); return 7; } }).run();
    expect(s.warnings.join()).toMatch(/stream.*not text/s);
  });
  it("keeps a partial receipt when the agent fails", async () => {
    const gov = make({ policy: allow });
    const agent = researcher(FACT);
    agent.run = async function () { await this.tools.read!({ id: "e" }); throw new Error("lost"); };
    expect((await failure(gov.protect(agent).run())).message).toBe("lost");
    const [receipt] = gov.storage.listReceipts({});
    expect([receipt!.execution_status, receipt!.sources.length]).toEqual(["failed", 1]);
  });
  it("supports manual executions, standalone checks and isolated concurrent runs", async () => {
    const gov = make({ modules: ["proof"], checkLinks: true, fetcher: async (u) => ({ status: 404, finalUrl: u, redirects: [], hash: "", length: 3 }) });
    const read = gov.protectTool(async (n: number) => `Station ${n} recorded ${n * 111} visitors.`, { name: "read" });
    const runs = await Promise.all([3, 5, 7].map((n) => gov.execution({ agentId: `a${n}` }, async (run) => { await read(n); return run.finish(`Station ${n} recorded ${n * 111} visitors. https://c.test/`); })));
    for (const r of runs) { expect(r.evidence).toHaveLength(1); expect(r.receipt!.claims[0]!.status).toBe("SUPPORTED"); expect(r.receipt!.citations[0]!.accessible).toBe(false); }
    const item = gov.registerEvidence({ sourceType: "document", sourceId: "d", text: FACT });
    expect((await gov.verifyClaims([FACT, "Berlin has nine rivers and forty bridges."], [item])).map((c) => c.status)).toEqual(["SUPPORTED", "INSUFFICIENT_EVIDENCE"]);
  });
  it("stores no excerpts when asked not to", async () => {
    const gov = make({ policy: allow, evidence: { store: "none" } });
    const r = await gov.protect(researcher(FACT)).run();
    expect(r.evidence[0]!.excerpt).toBeNull();
    expect(r.receipt!.claims[0]).toMatchObject({ status: "SUPPORTED", supporting: [] });
  });
});

describe("plugins", () => {
  const inline = (over: Partial<GovernancePlugin> = {}, manifest: object = {}): GovernancePlugin => ({
    manifest: { id: "p1", name: "P", version: "1.0.0", category: "policy", required_capabilities: ["decide"], ...manifest }, before_execution: () => ({ effect: "DENY", reason: "no" }), ...over });
  it("registers only what was reviewed, granted and compatible", async () => {
    const gov = make();
    await expect(gov.registerPlugin(inline())).rejects.toThrow(/trusted: true/);
    await expect(gov.registerPlugin(inline(), { trusted: true })).rejects.toThrow(/not granted/);
    await expect(gov.registerPlugin(inline(), { trusted: true, grant: ["decide", "args.read"] })).rejects.toThrow(/did not request/);
    await expect(gov.registerPlugin(inline({}, { api_version: "2.0" }), { trusted: true, grant: ["decide"] })).rejects.toThrow(/plugin API/);
    await expect(gov.registerPlugin(inline({}, { dependencies: { other: ">=1.0" } }), { trusted: true, grant: ["decide"] })).rejects.toThrow(/registered first/);
    await expect(gov.registerPlugin(inline({}, { config_schema: { type: "object", required: ["max"] } }), { trusted: true, grant: ["decide"] })).rejects.toThrow(/config.max is required/);
  });
  it("tightens decisions and can be disabled by an administrator", async () => {
    const gov = make({ policy: allow });
    await gov.registerPlugin(inline(), { trusted: true, grant: ["decide"] });
    const t = gov.protectTool(async () => 1, { name: "t" });
    expect((await failure(t())).message).toMatch(/plugin p1: no/);
    gov.setPluginEnabled("p1", false, { actor: "root" });
    expect(await t()).toBe(1);
  });
  it("runs isolated plugins without the parent environment, and blocks when they misbehave", async () => {
    process.env.SECRET_FOR_TEST = "leak";
    const outcome = async (mode: string) => {
      const gov = make({ policy: allow });
      const plugin = await ProcessPlugin.start([process.execPath, `${ROOT}packages/typescript-core/tests/fixtures/plugin.mjs`], { timeoutMs: 1500 });
      await gov.registerPlugin(plugin, { grant: ["decide"], config: { mode } });
      return gov.protectTool(async () => "ran", { name: "t" })().catch((e) => `${e.code}: ${e.message}`);
    };
    const [ok, deny, env, crash, hang] = await Promise.all(["ok", "deny", "env", "crash", "hang"].map(outcome));
    expect(ok).toBe("ran");
    expect(deny).toMatch(/action_denied.*over limit/);
    expect(env).toMatch(/undefined/);
    expect(crash).toMatch(/policy_indeterminate.*stopped unexpectedly/);
    expect(hang).toMatch(/policy_indeterminate.*did not answer/);
  });
  it("a verifier plugin must cite captured evidence", async () => {
    const gov = make({ policy: allow });
    const verify = (ids: (p: any) => string[]) => inline({ before_execution: undefined, verify_claims: (p: any) => [{ claim_id: p.claims[0].claim_id, status: "CONTRADICTED", evidence_ids: ids(p), explanation: "e" }] }, { category: "verification", required_capabilities: ["verify"] });
    await gov.registerPlugin(verify(() => ["evd_fake"]), { trusted: true, grant: ["verify"] });
    const r = await gov.protect(researcher(FACT)).run();
    expect(r.receipt!.claims[0]!.status).toBe("SUPPORTED");
    expect(r.warnings.join()).toMatch(/without citing/);
    const other = make({ policy: allow });
    await other.registerPlugin(verify((p) => [p.evidence[0].id]), { trusted: true, grant: ["verify"] });
    expect((await other.protect(researcher(FACT)).run()).receipt!.claims[0]).toMatchObject({ status: "CONTRADICTED", method: "plugin:p1" });
  });
});
