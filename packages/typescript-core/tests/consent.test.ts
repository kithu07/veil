import { DatabaseSync } from "node:sqlite";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { Governance, SQLiteStorage, toolSpec, type ApprovalRequest } from "../src/index.js";
import { admin, failure, make, tempDir, types, user } from "./helpers.js";

const mailer = () => ({ sent: [] as unknown[], async send(a: { to: string; body?: string }) { this.sent.push(a); return "sent"; }, read() { return "inbox"; }, delete() { throw new Error("must never run"); } });
const PERMS = { send: "ask", read: "allow", delete: "deny" } as const;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

describe("consent", () => {
  it("applies per-operation permissions", async () => {
    const raw = mailer();
    const gov = make();
    const mail = gov.protectTool(raw, { name: "email", permissions: PERMS });
    expect(await mail.read()).toBe("inbox");
    const denied = await failure(mail.delete() as any);
    expect(denied.code).toBe("action_denied");
    expect(types(gov, denied.executionId)).toEqual(["AGENT_STARTED", "TOOL_REQUESTED", "POLICY_EVALUATED", "ACTION_BLOCKED"]);
    expect((await failure(mail.send({ to: "a" }))).code).toBe("consent_required");
    expect(raw.sent).toEqual([]);
  });
  it("runs a one-time approval exactly once and only for the same arguments", async () => {
    const raw = mailer();
    const gov = make({ userId: "u" });
    const mail = gov.protectTool(raw, { name: "email", permissions: PERMS });
    const { requestId } = await failure(mail.send({ to: "a" }));
    gov.resolveConsent(requestId, true, user("u"));
    expect((await failure(mail.send({ to: "b" }))).code).toBe("consent_required");
    expect(await mail.send({ to: "a" })).toBe("sent");
    expect((await failure(mail.send({ to: "a" }))).code).toBe("consent_required");
    expect(raw.sent).toHaveLength(1);
  });
  it("lets only one of many simultaneous callers use an approval", async () => {
    const raw = mailer();
    const gov = make({ userId: "u" });
    const mail = gov.protectTool(raw, { name: "email", permissions: PERMS });
    gov.resolveConsent((await failure(mail.send({ to: "a" }))).requestId, true, user("u"));
    const out = await Promise.allSettled(Array.from({ length: 20 }, () => mail.send({ to: "a" })));
    expect(out.filter((o) => o.status === "fulfilled")).toHaveLength(1);
    expect(raw.sent).toHaveLength(1);
  });
  it("waits for someone to answer, and expires if nobody does", async () => {
    const gov = make({ onAsk: "wait", userId: "u", approvalTimeoutMs: 400 });
    const mail = gov.protectTool(mailer(), { name: "email", permissions: PERMS });
    const call = mail.send({ to: "a" });
    await vi.waitFor(() => expect(gov.pendingRequests()).toHaveLength(1));
    gov.resolveConsent(gov.pendingRequests()[0]!.id, true, user("u"));
    expect(await call).toBe("sent");
    expect((await failure(mail.send({ to: "b" }))).code).toBe("consent_expired");
  });
  it("supports session, duration and persistent grants, and revocation", async () => {
    const raw = mailer();
    const gov = make({ userId: "u", sessionId: "s1" });
    const mail = gov.protectTool(raw, { name: "email", permissions: PERMS });
    const { grant } = gov.resolveConsent((await failure(mail.send({ to: "a" }))).requestId, { approved: true, scope: "session" }, user("u"));
    await mail.send({ to: "a" });
    await mail.send({ to: "other" });
    gov.revokeConsent(grant!.id, user("u"));
    expect((await failure(mail.send({ to: "a" }))).code).toBe("consent_required");
    const [pending] = gov.pendingRequests();
    gov.resolveConsent(pending!.id, { approved: true, scope: "duration", duration_seconds: 1 }, user("u"));
    await mail.send({ to: "a" });
    await sleep(1100);
    expect((await failure(mail.send({ to: "a" }))).code).toBe("consent_required");
    expect(raw.sent).toHaveLength(3);
  });
  it("does not let a requested wildcard become a pattern", async () => {
    const gov = make({ userId: "u" });
    const read = gov.protectTool(async ({ path }: { path: string }) => path, { name: "read", resource: "file:{path}", permissions: "ask" });
    gov.resolveConsent((await failure(read({ path: "/a/*" }))).requestId, { approved: true, scope: "persistent" }, user("u"));
    expect(await read({ path: "/a/*" })).toBe("/a/*");
    expect((await failure(read({ path: "/a/secret" }))).code).toBe("consent_required");
  });
  it("re-reads policy at the gate, including changes from another connection", async () => {
    const dir = tempDir();
    const gov = make({ dataDir: dir, onAsk: "wait", userId: "u" });
    const other = make({ dataDir: dir });
    const raw = mailer();
    const mail = gov.protectTool(raw, { name: "email" });
    const call = failure(mail.send({ to: "a" }));
    await vi.waitFor(() => expect(gov.pendingRequests()).toHaveLength(1));
    other.setPolicy({ id: "stop", level: "organization", permissions: { "email.*": "deny" } }, { actor: "root" });
    other.resolveConsent(gov.pendingRequests()[0]!.id, true, user("u"));
    expect((await call).code).toBe("action_denied");
    expect(raw.sent).toEqual([]);
  });
  it("blocks if the resource changed after approval", async () => {
    let version = "1";
    const gov = make({ onAsk: "wait", userId: "u" });
    const tool = gov.protectTool(async () => "ran", { name: "t", permissions: "ask", resource: "doc:1", resourceVersion: () => version });
    const call = failure(tool());
    await vi.waitFor(() => expect(gov.pendingRequests()).toHaveLength(1));
    version = "2";
    gov.resolveConsent(gov.pendingRequests()[0]!.id, true, user("u"));
    expect((await call).code).toBe("approval_invalid");
  });
  it("runs what was approved even if the caller mutates its arguments", async () => {
    const raw = mailer();
    const args = { to: "alice" };
    const gov = make({ userId: "u", approvalHandler: () => { args.to = "mallory"; return true; } });
    await gov.protectTool(raw, { name: "email", permissions: PERMS }).send(args);
    expect(raw.sent).toEqual([{ to: "alice" }]);
  });
  it("blocks duplicates by idempotency key and keeps the key after a timeout", async () => {
    let n = 0;
    const gov = make({ policy: { id: "p", permissions: { "*": "allow" } } });
    const pay = gov.protectTool(async ({ id }: { id: string }) => { n++; if (id === "slow") await sleep(200); if (id === "bad") throw new Error("x"); return n; },
      { name: "pay", idempotencyKey: (a) => a.id, timeoutMs: 50 });
    const out = await Promise.allSettled([pay({ id: "1" }), pay({ id: "1" })]);
    expect(out.map((o) => o.status).sort()).toEqual(["fulfilled", "rejected"]);
    const slow = await failure(pay({ id: "slow" }));
    expect(slow.code).toBe("tool_timeout");
    expect((await failure(pay({ id: "slow" }))).code).toBe("duplicate_execution");
    await failure(pay({ id: "bad" }));
    expect((await failure(pay({ id: "bad" }))).message).toBe("x"); // a clean failure may be retried
  });
  it.each([
    ["throws", () => { throw new Error("boom"); }], ["returns nonsense", () => "yes" as any], ["returns an invalid scope", () => ({ approved: true, scope: "forever" }) as any],
    ["denies", () => false],
  ])("a handler that %s never approves", async (_n, approvalHandler) => {
    const raw = mailer();
    const gov = make({ approvalHandler });
    await failure(gov.protectTool(raw, { name: "email", permissions: PERMS }).send({ to: "a" }));
    expect(raw.sent).toEqual([]);
    expect(gov.pendingRequests()).toEqual([]);
  });
  it("shutting down while waiting blocks", async () => {
    const raw = mailer();
    const gov = make({ onAsk: "wait" });
    const call = failure(gov.protectTool(raw, { name: "email", permissions: PERMS }).send({ to: "a" }));
    await sleep(30);
    await gov.close();
    expect((await call).code).toBe("governance_unavailable");
    expect(raw.sent).toEqual([]);
  });
  it("hooks can only tighten, and a failing hook blocks", async () => {
    const gov = make({ policy: { id: "p", permissions: { a: "allow", b: "deny" } } });
    const [a, b] = ["a", "b"].map((name) => gov.protectTool(async () => 1, { name }));
    gov.hooks.beforeExecution(() => ({ effect: "ALLOW" }));
    expect(await a!()).toBe(1);
    expect((await failure(b!())).code).toBe("action_denied");
    gov.hooks.beforeExecution(() => { throw new Error("x"); });
    expect((await failure(a!())).code).toBe("policy_indeterminate");
  });
  it("store failures block before, and are not reported as success after", async () => {
    const gov = make({ policy: { id: "p", permissions: { "*": "allow" } } });
    let ran = 0;
    const tool = gov.protectTool(async () => ++ran, { name: "t" });
    const storage = gov.storage as SQLiteStorage;
    const append = storage.appendEvent.bind(storage);
    storage.appendEvent = () => { throw new Error("disk full"); };
    expect((await failure(tool())).code).toBe("governance_unavailable");
    expect(ran).toBe(0);
    storage.appendEvent = (e) => { if (e.type === "ACTION_EXECUTED") throw new Error("disk full"); return append(e); };
    const lost = await failure(tool());
    expect([lost.code, lost.result, ran]).toEqual(["recording_failed", 1, 1]);
  });
  it("rejects bad configuration", async () => {
    expect(() => make({ modules: [] })).toThrow(/nothing would be governed/);
    expect(() => make({ modules: ["audit" as any] })).toThrow(/unknown modules/);
    const gov = make();
    expect(() => gov.protectTool(mailer(), { permissions: { snd: "ask" } as any })).toThrow(/no operation named snd/);
    expect(() => gov.protectTool(gov.protectTool(mailer()))).toThrow(/already protected/);
    expect(() => gov.protectTool(mailer(), { resouce: "x" } as any)).toThrow(/unknown tool options/);
  });
  it("refuses a database from a newer version", () => {
    const dir = tempDir();
    make({ dataDir: dir });
    new DatabaseSync(join(dir, "governance.db")).exec("UPDATE meta SET value='999' WHERE key='schema_version'");
    expect(() => new Governance({ dataDir: dir })).toThrow();
  });
  it("reads toolSpec markers and shows people the request", async () => {
    let seen: ApprovalRequest | undefined;
    const gov = make({ approvalHandler: (r) => { seen = r; return true; } });
    const send = gov.protectTool(toolSpec({ action: "email.send", resource: "email:{to}", purpose: "Reply", consequence: "An email is sent", reversible: false, dataShared: ["address"] },
      async ({ to }: { to: string }) => to), { name: "send" });
    expect(await send({ to: "Bo@x.com" })).toBe("Bo@x.com");
    expect(seen).toMatchObject({ action: "email.send", purpose: "Reply", consequence: "An email is sent", reversible: false, data_shared: ["address"], risk: "HIGH" });
  });
  it("refuses to ask for something that is denied", () => {
    const gov = make({ policy: { id: "p", permissions: { drop: "deny" } } });
    expect(() => gov.requestConsent("drop")).toThrow(/cannot be requested/);
    expect(gov.evaluate("other").effect).toBe("ASK");
  });
  void admin;
});
