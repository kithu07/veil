"""Measures the Python SDK's overhead and checks it against the budgets below. Takes about 20 seconds.

    python benchmarks/bench.py [--json results.json]
"""
import argparse, json, platform, statistics, subprocess, sys, tempfile, time, tracemalloc
from pathlib import Path

from governance_os import Governance, SourceType, ToolSpec
from governance_os.models import GovernanceRequest
from governance_os.proof.evidence import Capture, EvidenceConfig, to_live
from governance_os.proof.extraction import HeuristicExtractor
from governance_os.proof.verification import LexicalVerifier
from governance_os.redaction import Redactor

# p95 budgets in milliseconds. Chosen so governance stays small next to a network or model call (typically 100 ms or more).
BUDGET = {"import and start": 1500, "policy evaluation, 100 rules": 2, "allowed call, both modules, on disk": 25, "allowed call, consent only, on disk": 20,
          "request, approve and run": 50, "one audit event, on disk": 5, "receipt: 20 claims, 10 sources of 5 kB": 400}


def measure(fn, n, warmup=5):
    for _ in range(warmup):
        fn()
    out = []
    for _ in range(n):
        t = time.perf_counter(); fn(); out.append((time.perf_counter() - t) * 1000)
    out.sort()
    return {"n": n, "p50_ms": round(statistics.median(out), 3), "p95_ms": round(out[int(n * .95) - 1], 3), "max_ms": round(out[-1], 3)}


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--json"); a = ap.parse_args()
    results = {}
    with tempfile.TemporaryDirectory() as tmp:
        start = [sys.executable, "-c", "from governance_os import Governance; Governance(mode='memory')"]
        results["import and start"] = measure(lambda: subprocess.run(start, check=True), 10, 1)

        rules = {"id": "p", "permissions": {**{f"tool{i}.*": "ask" for i in range(99)}, "bench.*": "allow"}}
        gov = Governance(data_dir=Path(tmp) / "a", policy=rules, user_id="u")
        req = GovernanceRequest(action="bench.read", resource="file:/a/b")
        results["policy evaluation, 100 rules"] = measure(lambda: gov.policy.evaluate(req), 2000)
        spec = ToolSpec(tool="bench", action="bench.read")
        results["allowed call, both modules, on disk"] = measure(lambda: gov.execute(spec, lambda: "x" * 500), 300)
        only = Governance(modules=["consent"], data_dir=Path(tmp) / "b", policy=rules)
        results["allowed call, consent only, on disk"] = measure(lambda: only.execute(spec, lambda: "x" * 500), 300)
        results["one audit event, on disk"] = measure(lambda: gov._emit("PLUGIN_EVENT", None), 1000)
        asking = Governance(data_dir=Path(tmp) / "c", user_id="u", approval_handler=lambda r: True)
        n = iter(range(10**6))
        results["request, approve and run"] = measure(lambda: asking.execute(ToolSpec(tool="t", action="t"), lambda i: i, (next(n),)), 200)

        filler = " ".join(f"Station {i} recorded {i * 37} visitors during the spring season." for i in range(75))
        text = " ".join(f"Station {i} recorded {i * 37} visitors during the spring season." for i in range(20))
        live = [to_live(Capture(SourceType.DOCUMENT, f"d{i}", filler), config=EvidenceConfig(), redactor=Redactor(), captured_by="runtime") for i in range(10)]
        results["receipt: 20 claims, 10 sources of 5 kB"] = measure(lambda: LexicalVerifier().verify(HeuristicExtractor().extract(text), live), 20, 1)

        tracemalloc.start(); before = tracemalloc.get_traced_memory()[0]
        for _ in range(1000):
            only.execute(spec, lambda: "x")
        growth = (tracemalloc.get_traced_memory()[0] - before) / 1024
        tracemalloc.stop()
        for g in (gov, only, asking):
            g.close()
    ok = True
    print(f"{'operation':<42}{'p50':>9}{'p95':>9}{'max':>9}{'budget':>9}")
    for name, r in results.items():
        r["budget_ms"] = BUDGET[name]; r["within_budget"] = r["p95_ms"] <= BUDGET[name]; ok &= r["within_budget"]
        print(f"{name:<42}{r['p50_ms']:>9}{r['p95_ms']:>9}{r['max_ms']:>9}{BUDGET[name]:>9}{'' if r['within_budget'] else '  OVER'}")
    print(f"memory kept after 1,000 governed calls: {growth:.0f} KiB (budget 512)")
    ok &= growth < 512
    if a.json:
        Path(a.json).write_text(json.dumps({"python": platform.python_version(), "machine": f"{platform.system()} {platform.machine()}", "memory_growth_kib": round(growth), "results": results}, indent=2) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
