# Architecture

Written before the engines, and updated where implementation changed a decision.

## Shape

```
existing agent ──▶ Governance SDK (wrapper / middleware / protected tool)
                        │
                  orchestrator  ── one lifecycle, whichever modules are on
                   │          │
             CONSENT OS     PROOF OS
        policy·risk·grants   evidence·claims·citations
                   │          │
              event log (hash chain) · receipts
                        │
                 Storage (SQLite)  ◀── optional HTTP server + dashboard
```

Everything left of "optional" runs inside the agent's process. The dashboard is a second
process that reads and writes the same SQLite file, so the core never needs it.

## Decisions

| Decision | Reason |
|---|---|
| Policy, consent, proof and event code are modules of one core package per language, not separate packages | They share one transaction. Splitting them would add version skew without a use case for installing one alone; `modules=[...]` already makes them independent. |
| TypeScript is a native engine, not a client of the Python runtime | A Node developer should not need Python. Drift is controlled by `schemas/conformance`, which both suites run. |
| Both languages share one database format | The dashboard shows and approves requests from either. |
| Raw SQLite behind a `Storage` interface, not SQLAlchemy | The enforcement gate depends on exact transaction control (`BEGIN IMMEDIATE`), and the TypeScript side must share the schema. |
| The MCP adapter is a stdio proxy | It works with any MCP client and server in any language, and is a real process boundary. |

## Execution lifecycle

1. Build a request: agent, user, session, action, resource, arguments.
2. Record `TOOL_REQUESTED`.
3. Evaluate policy, then risk, then plugins/hooks (which may only tighten).
4. `ASK`: look for a valid grant; otherwise create an approval request and wait or raise.
5. **Gate** — one write transaction that re-evaluates policy, re-checks the grant or consumes the
   single-use approval, and records `ACTION_ALLOWED`. If any part fails, nothing runs.
6. Run the tool through the controlled adapter.
7. Record the observed outcome, then evidence.
8. When the agent finishes: extract claims, map them to evidence, write the receipt.

With only PROOF enabled, steps 3–5 are skipped and events carry `decision: null`; the result's
`modules` lists what was on. With no modules enabled, `Governance` refuses to start, because a wrapper that
governs nothing would be misleading.

## Policy precedence

Levels, highest first: `organization`, `user`, `agent`, `tool`, `session`.

1. Any matching organization `DENY` → **DENY**.
2. A matching organization rule with `override: true` → its effect. This is the only thing that can
   beat a lower-level deny. `override` on any other level is rejected at validation.
3. Any other matching `DENY` → **DENY**, regardless of how specific a competing allow is.
4. Within each level the most specific matching rule wins (`ask` wins ties).
5. Across levels the most restrictive result wins, so a lower level can narrow but not widen.
6. No explicit rule: the most restrictive applicable `default`; with no default at all, **ASK**.
7. Risk thresholds, hooks and plugins can move the result toward DENY, never toward ALLOW.
8. A consent grant turns ASK into ALLOW. It never affects DENY.
9. Any error while evaluating → **INDETERMINATE**, which blocks.

## Consistency guarantees

- A policy change or revocation that commits before the gate transaction is honoured by it, in any
  process sharing the database.
- One that commits after the gate does not interrupt a running tool. The action's record is marked
  `revoked_during_execution`, and the next call is blocked.
- A single-use approval is consumed by a conditional update, so exactly one caller can win.
- If the outcome cannot be recorded after a tool ran, the caller gets `RecordingError` carrying the
  result. It is never reported as an ordinary success.

## Approval binding

An approval is an HMAC token over: request id, agent, user, session, action, resource, argument
digest, resource version and expiry. Changing any of them invalidates it. Session, timed and
persistent grants deliberately do not bind arguments; the prompt states that.

## Event contract

`id, type, timestamp, execution_id, trace_id, parent_id, agent_id, user_id, session_id, module,
action, resource, decision, policy_version, outcome, metadata`. Events are append-only (SQL triggers
reject update and delete) and hash-chained over RFC 8785 canonical JSON.

## Plugin contract

A plugin declares a manifest (id, version, api version, category, capabilities, config schema) and
implements `initialize`, `before_execution`, `after_execution`, `collect_evidence`,
`verify_claims`, `shutdown`. In-process plugins require `trusted=True`. Others run in a child
process over JSON lines, get only granted capabilities, and are killed on timeout. A failing
`before_execution` blocks the action; a failing later hook is recorded and surfaced as a warning.

## Integration boundary

Only calls that pass through a wrapper are governed. `coverage` on every protected agent lists what
was intercepted and what could not be. See [the threat model](../security/threat-model.md).
