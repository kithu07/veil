// The same measurements for the TypeScript SDK. Run after `npm run build -w @governance-os/core`.
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import { Governance, HeuristicExtractor, LexicalVerifier } from "@governance-os/core";

const BUDGET = { "import and start": 800, "policy evaluation, 100 rules": 2, "allowed call, both modules, on disk": 25, "allowed call, consent only, on disk": 20, "request, approve and run": 50, "receipt: 20 claims, 10 sources of 5 kB": 400 };
async function measure(fn, n, warmup = 5) {
  for (let i = 0; i < warmup; i++) await fn();
  const out = [];
  for (let i = 0; i < n; i++) { const t = performance.now(); await fn(); out.push(performance.now() - t); }
  out.sort((a, b) => a - b);
  const r = (x) => Math.round(x * 1000) / 1000;
  return { n, p50_ms: r(out[n >> 1]), p95_ms: r(out[Math.floor(n * 0.95) - 1]), max_ms: r(out[n - 1]) };
}
const dir = mkdtempSync(join(tmpdir(), "gov-bench-"));
const policy = { id: "p", permissions: { ...Object.fromEntries(Array.from({ length: 99 }, (_, i) => [`tool${i}.*`, "ask"])), "bench.*": "allow" } };
const results = {};
const start = 'import("@governance-os/core").then(({Governance})=>new Governance({mode:"memory"}))';
results["import and start"] = await measure(() => execFileSync(process.execPath, ["-e", start], { cwd: import.meta.dirname, stdio: "ignore" }), 10, 1);
const gov = new Governance({ dataDir: join(dir, "a"), policy, userId: "u" });
results["policy evaluation, 100 rules"] = await measure(() => gov.evaluate("bench.read", "file:/a/b"), 2000);
const spec = { tool: "bench", action: "bench.read" };
results["allowed call, both modules, on disk"] = await measure(() => gov.execute(spec, () => "x".repeat(500)), 300);
const only = new Governance({ modules: ["consent"], dataDir: join(dir, "b"), policy });
results["allowed call, consent only, on disk"] = await measure(() => only.execute(spec, () => "x".repeat(500)), 300);
const asking = new Governance({ dataDir: join(dir, "c"), userId: "u", approvalHandler: () => true });
let i = 0;
results["request, approve and run"] = await measure(() => asking.execute({ tool: "t", action: "t" }, (x) => x, [i++]), 200);
const station = (k) => Array.from({ length: k }, (_, n) => `Station ${n} recorded ${n * 37} visitors during the spring season.`).join(" ");
const live = Array.from({ length: 10 }, (_, n) => ({ text: station(75), item: { id: `e${n}`, source_id: `d${n}`, source_url: null, title: null, completeness: "full", captured_by: "runtime", source_type: "document", observation: "tool_output" } }));
results["receipt: 20 claims, 10 sources of 5 kB"] = await measure(() => new LexicalVerifier().verify(new HeuristicExtractor().extract(station(20)), live), 20, 1);
let ok = true;
console.log(`${"operation".padEnd(42)}${["p50", "p95", "max", "budget"].map((h) => h.padStart(9)).join("")}`);
for (const [name, r] of Object.entries(results)) {
  Object.assign(r, { budget_ms: BUDGET[name], within_budget: r.p95_ms <= BUDGET[name] });
  ok &&= r.within_budget;
  console.log(name.padEnd(42) + [r.p50_ms, r.p95_ms, r.max_ms, r.budget_ms].map((x) => String(x).padStart(9)).join("") + (r.within_budget ? "" : "  OVER"));
}
for (const g of [gov, only, asking]) await g.close();
rmSync(dir, { recursive: true, force: true });
const out = process.argv.indexOf("--json");
if (out > 0) writeFileSync(process.argv[out + 1], JSON.stringify({ node: process.version, machine: `${process.platform} ${process.arch}`, results }, null, 2) + "\n");
process.exitCode = ok ? 0 : 1;
