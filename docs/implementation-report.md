# Implementation report

Version 0.1.0, 24 December 2026. Results are from one Mac (macOS, Python 3.9.6, Node 22.16).

## Fully implemented

| Deliverable | Where |
|---|---|
| Consent engine: policy, approvals, four grant lengths, revocation, one-time tokens | `packages/python-core`, `packages/typescript-core` |
| Proof engine: capture, claims, verification, citations, signed receipts | same |
| Shared pipeline, with either or both modules | same |
| Python and TypeScript SDKs sharing one database format | same, checked by `schemas/conformance` |
| SQLite storage and hash-chained event log | same |
| Plugin interface, isolated plugin processes, example plugin | `examples/plugin-business-hours` |
| Approval prompt: React component, hook, framework-free controller | `packages/react-consent-ui` |
| HTTP server, command line, dashboard | `packages/python-core`, `apps/dashboard` |
| MCP proxy for stdio servers | `packages/python-mcp` |
| LangChain tools | `packages/python-langchain` |
| End-to-end demo, five examples, benchmarks | `apps/demo`, `examples`, `benchmarks` |

## Partly implemented

| Part | What is missing |
|---|---|
| Claim verification | Compares words and figures, in English. No understanding of meaning, and no accuracy measurement on a public dataset |
| TypeScript SDK | No `authorize`, `export_audit` or OpenTelemetry |
| MCP | No HTTP transport. No receipts, because the proxy never sees the final answer |
| LangChain | No tools that return artifacts |
| Plugin isolation | Separate process with limited input, not an operating system sandbox |
| Audit log | Reveals edits, but not a full rebuild, a cut-off end, or an old copy put back |

## Not implemented

CrewAI, AutoGen, OpenAI Agents SDK and Vercel AI SDK adapters; ready-made Gmail, calendar or browser tools (the demo's are local stand-ins); remote mode; single sign-on; notifications; a Docker image; continuous integration; publishing to PyPI or npm. The full list is in [limitations](security/limitations.md).

## Integrations actually tested

| Integration | How |
|---|---|
| MCP | The official TypeScript SDK as both client and server, through the proxy |
| LangChain and LangGraph | `langchain-core` 0.3.86 and LangGraph 0.6.11's `ToolNode`, with a scripted model. No live LLM was used |
| Python and TypeScript together | One data directory used by both: policies, grants, event chain and receipts |
| OpenTelemetry | The Python SDK's in-process bridge, without an external collector |

## Test results

| Suite | Passed |
|---|---|
| Python core | 199 |
| MCP proxy | 4 |
| LangChain | 3 |
| TypeScript core | 128 |
| Approval prompt | 15 |
| Demo checks | 15 |
| Documentation examples run | 24 (2 skipped, marked in the page source) |

Type checks pass. `npm audit` reports no known vulnerabilities; Python dependencies were not audited. The Python and TypeScript core packages were also built, installed in empty projects and used from there.

During the final run, two tests failed once when all suites ran at the same time: one hit a 5-second limit, and one read a log file before it was created. Both were faults in the tests. They were fixed, and passed when the suites were run together again.

The dashboard has no automated browser tests. It was checked by hand in a Chromium-based browser: signing in, approving a waiting request, revoking a grant, creating a policy, checking the log, reading receipts, in light and dark mode, and at phone width.

## Security tests performed

Automated, and listed by threat in the [threat model](security/threat-model.md): token replay and forgery, simultaneous use of one approval, expiry and revocation races, policy and grant tampering, event log edits, access across users and agents, agents approving themselves, forged and laundered evidence, tool bypass, hostile plugins, unsafe link targets, and the server's sign-in, role and browser protections.

There has been no independent review, penetration test or fuzzing.

## Unresolved concerns

No known defect lets a governed call skip its check. These design limits matter most:

1. Code in the same process, or with access to the data directory, can get around the guard.
2. The application states who the user is, and the SDK believes it.
3. Word matching can call a carefully worded false statement supported.
4. The event log needs an external copy of its `head` to detect replacement.
5. `node:sqlite` is still marked experimental by Node.

## Benchmarks

95th percentile in milliseconds. The budgets were set by this project. Reproduce with `benchmarks/bench.py` and `benchmarks/bench.mjs`; raw results are in `benchmarks/results`.

| | Python | TypeScript | Budget |
|---|---|---|---|
| Import and start | 278 | 178 | 1500 / 800 |
| Policy check, 100 rules | 0.33 | 0.35 | 2 |
| Allowed call, both modules | 4.3 | 6.9 | 25 |
| Allowed call, consent only | 3.3 | 3.8 | 20 |
| Request, approve and run | 11.9 | 4.8 | 50 |
| Receipt, 20 claims and 10 sources | 340 | 63 | 400 |

An earlier Python run on the same machine measured 201 ms for the receipt, so expect variation. Memory kept after 1,000 Python calls: 31 KiB.

## Run it

```bash
python3 -m venv .venv && source .venv/bin/activate
```

```bash
npm install && npm run build
```

```bash
python3 -m pip install "./packages/python-core[server,signing]"
```

```bash
python3 apps/demo/demo.py --serve
```

Tests are in [CONTRIBUTING](../CONTRIBUTING.md), and steps before publishing in the [release checklist](release-checklist.md).
