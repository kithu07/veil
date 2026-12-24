import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, test } from "vitest";
import { canonicalJson, normalizeResource } from "../src/canonical.js";
import { RISKS, governanceRequest } from "../src/models.js";
import { RiskEngine, evaluate, parsePolicy } from "../src/policy.js";
import { checkSyntax } from "../src/proof/citations.js";
import { toLive } from "../src/proof/evidence.js";
import { HeuristicExtractor } from "../src/proof/extraction.js";
import { LexicalVerifier } from "../src/proof/verification.js";
import { Redactor } from "../src/redaction.js";
import { verifyReceipt } from "../src/index.js";
import { ROOT, make, tempDir, user, vectors } from "./helpers.js";

const [canon, policy, claims] = [vectors("canonical"), vectors("policy"), vectors("claims")];

describe("vectors shared with Python", () => {
  test.each(canon.canonical as any[])("canonical $expected", (c: any) => expect(canonicalJson(c.value)).toBe(c.expected));
  test.each(canon.resources as any[])("resource %s", (raw: string, expected: string) => expect(normalizeResource(raw)).toBe(expected));
  test.each(canon.redaction as any[])("redaction %s", (raw: string, expected: string) => expect(new Redactor().text(raw)).toBe(expected));
  test.each(policy.cases as any[])("policy: $name", (c: any) => {
    const req = governanceRequest(c.request);
    let { effect, threshold } = evaluate(c.policies.map(parsePolicy), req, new Date(policy.now));
    const risk = new RiskEngine().assess(req);
    if (effect === "ALLOW" && threshold && RISKS.indexOf(risk) >= RISKS.indexOf(threshold)) effect = "ASK";
    expect(effect).toBe(c.effect);
    if (c.risk) expect(risk).toBe(c.risk);
  });
  test.each(policy.invalid.map((p: unknown) => [p]) as any[])("invalid policy %j", (p) => expect(() => parsePolicy(p)).toThrow(/invalid policy/));
  test.each(claims.extraction as any[])("extract $text", (c: any) => {
    const out = new HeuristicExtractor().extract(c.text);
    expect(out.map((x) => x.text)).toEqual(c.claims);
    if (c.citations) expect(out.map((x) => x.citations)).toEqual(c.citations);
  });
  test.each(claims.verification as any[])("verify $claim → $status", (c: any) => {
    const live = c.evidence.map((text: string, i: number) => toLive({ sourceType: "web_page", sourceId: `s${i}`, text, completeness: c.completeness ?? "full" },
      { config: {}, redactor: new Redactor(), identity: { captured_by: c.captured_by ?? "runtime" } }));
    const [out] = new LexicalVerifier().verify([new HeuristicExtractor().extract(c.claim)[0]!], live);
    expect([out!.status, out!.conflict]).toEqual([c.status, c.conflict ?? false]);
  });
  test.each(claims.citations as any[])("citation %s", (url: string, valid: boolean, domain: string | null) => {
    const c = checkSyntax(url);
    expect([c.valid_syntax, c.domain]).toEqual([valid, domain]);
  });
  it("bundles the shared source data unchanged", () => {
    expect(JSON.parse(readFileSync(`${ROOT}packages/typescript-core/src/data/defaults.json`, "utf8"))).toEqual(JSON.parse(readFileSync(`${ROOT}schemas/shared/defaults.json`, "utf8")));
    expect(JSON.parse(readFileSync(`${ROOT}packages/typescript-core/src/data/schema.json`, "utf8")).sql).toBe(readFileSync(`${ROOT}schemas/shared/schema.sql`, "utf8"));
  });
});

const python = join(ROOT, ".venv/bin/python");
describe.skipIf(!existsSync(python))("one data directory used from both languages", () => {
  const run = (code: string, dir: string) => JSON.parse(execFileSync(python, ["-c", `import json,sys\nfrom governance_os import Governance\nD=sys.argv[1]\n${code}`, dir], { encoding: "utf8" }));

  it("shares policies, grants, the audit chain and receipts", async () => {
    const dir = tempDir();
    run(`g=Governance(data_dir=D)\ng.set_policy({"id":"p","permissions":{"send":"ask","drop":"deny","read":"allow"}},actor="admin")\nprint(1)`, dir);
    const gov = make({ dataDir: dir, userId: "u", signReceipts: true });
    let sent = 0;
    const send = gov.protectTool(async () => { sent++; return "ok"; }, { name: "send", resource: "mail:a" });
    const asked = await send().catch((e) => e);
    expect(asked.code).toBe("consent_required");
    // Approved in Python, enforced in TypeScript.
    const out = run(`from governance_os.models import ApprovalDecision, Principal\ng=Governance(data_dir=D)\nr=g.pending_requests()[0]\ng.resolve_consent(r.id, ApprovalDecision(approved=True), principal=Principal(id="u",role="user"))\nprint(json.dumps(r.id))`, dir);
    expect(out).toBe(asked.requestId);
    await send();
    expect(sent).toBe(1);
    expect((await send().catch((e) => e)).code).toBe("consent_required"); // consumed
    // Granted in TypeScript, honoured in Python, bound to the same resource digest.
    const again = gov.requestConsent("send", "mail:b", { agentId: "default" });
    gov.resolveConsent(again.id, { approved: true, scope: "persistent" }, user("u"));
    expect(run(`g=Governance(data_dir=D,user_id="u",on_ask="raise")\nf=g.protect_tool(lambda: "py", name="send", resource="mail:b")\nprint(json.dumps(f()))`, dir)).toBe("py");
    // A TypeScript receipt verifies in Python with the same key, and both writers extend one chain.
    const agent = gov.protect({ name: "a", tools: { read: async () => "Mount Everest is 8,849 metres tall." }, async run() { await (this as any).tools.read(); return "Mount Everest is 8,849 metres tall."; } });
    const result = await agent.run();
    expect(result.receipt!.claims[0]!.status).toBe("SUPPORTED");
    expect(verifyReceipt(result.receipt!, gov.keyring.publicKey().publicKey)).toEqual({ hashValid: true, signed: true, signatureValid: true });
    const seen = run(`from governance_os.proof.receipts import verify_receipt\ng=Governance(data_dir=D)\nr=g.get_receipt("${result.receipt!.receipt_id}")\nv=verify_receipt(r, "${gov.keyring.publicKey().publicKey}")\nprint(json.dumps([v["hash_valid"], v["signature_valid"], g.verify_audit()["valid"]]))`, dir);
    expect(seen).toEqual([true, true, true]);
    expect(gov.verifyAudit().valid).toBe(true);
  }, 60_000);
});
