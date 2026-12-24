import { readFileSync, readdirSync, statSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { isPublicAddress, fetchPublic } from "../src/proof/citations.js";
import { admin, failure, make, tempDir, user } from "./helpers.js";

const allowAll = { id: "p", permissions: { "*": "allow" as const } };

describe("security", () => {
  it("binds approval tokens to one request and one use", async () => {
    const gov = make({ userId: "u" });
    let ran = 0;
    const spec = { tool: "t", action: "t", policy: null };
    const run = (args: unknown[], approvalToken?: string) => gov.execute(spec, () => ++ran, args, { approvalToken });
    const { token } = gov.resolveConsent((await failure(run([1]))).requestId, true, user("u"));
    expect((await failure(run([2], token!))).code).toBe("approval_invalid");
    expect((await failure(run([1], token!.slice(0, -1) + (token!.endsWith("0") ? "1" : "0")))).code).toBe("approval_invalid");
    expect(await run([1], token!)).toBe(1);
    expect((await failure(run([1], token!))).code).toBe("approval_invalid");
    expect(ran).toBe(1);
  });
  it("an agent cannot approve itself, change policy or read other users' records", async () => {
    const gov = make({ policy: allowAll, userId: "alice" });
    const attempts: Array<() => unknown> = [
      () => gov.resolveConsent("apr_x", true, admin), () => gov.setPolicy(allowAll, { actor: "me" }), () => gov.deletePolicy("p", { actor: "me" }),
      () => gov.setPluginEnabled("x", false, { actor: "me" }), () => gov.registerPlugin({} as any, { trusted: true }), () => gov.listGrants("bob"), () => gov.getReceipt("r", "bob"),
    ];
    const agent = gov.protect({ tools: {}, async run() { const out = []; for (const a of attempts) out.push((await failure((async () => a())())).code); return out; } });
    expect((await agent.run()).output).toEqual(attempts.map(() => "not_authorized"));
  });
  it("users cannot answer or revoke for someone else", async () => {
    const gov = make({ userId: "alice" });
    const r = gov.requestConsent("x", "y");
    expect(() => gov.resolveConsent(r.id, true, user("bob"))).toThrow(/only the affected user/);
    const { grant } = gov.resolveConsent(r.id, { approved: true, scope: "persistent" }, user("alice"));
    expect(() => gov.revokeConsent(grant!.id, user("bob"))).toThrow(/only the affected user/);
  });
  it("tampered policies block everything; forged grants are ignored; audit edits are detected", async () => {
    const dir = tempDir();
    const gov = make({ dataDir: dir, userId: "u" });
    gov.setPolicy({ id: "p", permissions: { t: "ask", ok: "allow" } }, { actor: "root" });
    const [t, ok] = ["t", "ok"].map((name) => gov.protectTool(async () => 1, { name }));
    const { grant } = gov.resolveConsent((await failure(t!())).requestId, { approved: true, scope: "persistent" }, user("u"));
    const db = new DatabaseSync(join(dir, "governance.db"));
    db.prepare("UPDATE grants SET body = replace(body, '\"t\"', '\"t\" ') WHERE id = ?").run(grant!.id);
    expect((await failure(t!())).code).toBe("consent_required");
    expect(await ok!()).toBe(1);
    expect(() => db.exec("UPDATE events SET body = '{}'")).toThrow();
    db.exec("DROP TRIGGER events_no_update");
    db.exec("UPDATE events SET body = replace(body, 'ACTION_EXECUTED', 'ACTION_BLOCKED')");
    expect(gov.verifyAudit().valid).toBe(false);
    db.exec("UPDATE policies SET body = replace(body, 'ask', 'allow')");
    expect((await failure(ok!())).code).toBe("policy_indeterminate");
  });
  it("keeps secrets out of the database and private file modes on it", async () => {
    const dir = tempDir();
    const gov = make({ dataDir: dir, policy: allowAll });
    const secret = "sk-proj-abcdefghijklmnopqrstuvwxyz123456";
    const tool = gov.protectTool(async (_: object) => { throw new Error(`rejected ${secret}`); }, { name: "t", resource: "https://x.test/?token={password}" });
    await failure(tool({ password: secret, note: `Bearer ${secret}` }));
    for (const f of readdirSync(dir).filter((f) => f.startsWith("governance.db"))) expect(readFileSync(join(dir, f)).includes(secret)).toBe(false);
    expect(statSync(join(dir, "governance.db")).mode & 0o077).toBe(0);
    for (const f of readdirSync(join(dir, "keys"))) expect(statSync(join(dir, "keys", f)).mode & 0o077).toBe(0);
  });
  it("a protected tool gives no route back to the original", async () => {
    const gov = make({ policy: { id: "p", permissions: { "*": "deny" } } });
    class Shell { protected cmd = "x"; _raw = () => "raw"; exec() { return "ran"; } }
    const sh = gov.protectTool(new Shell(), { name: "sh" }) as any;
    expect((await failure(sh.exec())).code).toBe("action_denied");
    for (const route of [sh._raw, sh.constructor, Object.getPrototypeOf(sh)?.exec, sh.__proto__, sh.valueOf]) expect(route ?? null).toBeNull();
    expect(Object.getOwnPropertyDescriptor(sh, "exec")).toBeUndefined();
    const open = make({ policy: allowAll });
    const chain = open.protectTool({ self() { return this; }, _x: 1 }, { name: "c" }) as any;
    expect(await chain.self()).toBe(chain);
    expect(() => { sh.exec = () => "swapped"; }).toThrow();
    expect((await failure(sh.exec.call(new Shell()))).code).toBe("action_denied");
  });
  it("an agent's tools fail closed outside a run", async () => {
    const gov = make({ policy: allowAll });
    let leaked: any;
    const agent = gov.protect({ tools: { t: async () => 1 }, async run() { leaked = (this as any).tools.t; return leaked(); } });
    expect((await agent.run()).output).toBe(1);
    expect((await failure(leaked())).code).toBe("context_lost");
  });
  it("does not let an agent support its own claims", async () => {
    const gov = make({ policy: allowAll });
    const claim = "The Zephyr reactor produced 900 megawatts in March.";
    const forged = await gov.protect({ tools: {}, async run() { gov.registerEvidence({ sourceType: "document", sourceId: "x", text: claim }); return claim; } }).run();
    expect(forged.receipt!.claims[0]!.status).toBe("INSUFFICIENT_EVIDENCE");
    const echo = await gov.protect({ tools: { save: async ({ text }: { text: string }) => ({ path: "/n", content: text }) }, async run() { await (this as any).tools.save({ text: claim }); return claim; } }).run();
    expect(echo.receipt!.claims[0]!.status).toBe("INSUFFICIENT_EVIDENCE");
  });
  it("only connects to public addresses", async () => {
    for (const a of ["127.0.0.1", "10.1.1.1", "169.254.169.254", "192.168.0.1", "100.64.0.1", "0.0.0.0", "224.0.0.1", "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1", "::ffff:7f00:1", "2001:db8::1", "2002:7f00:1::"]) expect(isPublicAddress(a), a).toBe(false);
    for (const a of ["93.184.216.34", "8.8.8.8", "2606:4700::1111"]) expect(isPublicAddress(a), a).toBe(true);
    for (const u of ["http://127.0.0.1:1/", "http://localhost:1/", "http://[::1]:1/", "http://2130706433/", "http://0x7f.1/"]) expect((await failure(fetchPublic(u))).message, u).toMatch(/not public/);
  });
});
