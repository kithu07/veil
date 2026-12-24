# API reference

Python uses snake_case and TypeScript camelCase for the same operations. In TypeScript, everything that runs code returns a promise. Type definitions ship with both packages.

## `Governance(options)`

| Python | TypeScript | Default | |
|---|---|---|---|
| `modules` | `modules` | both | `"consent"`, `"proof"` or both. None is an error |
| `mode` | `mode` | `"local"` | `"local"` stores files; `"memory"` keeps nothing |
| `data_dir` | `dataDir` | `".governance"` | Database and keys |
| `policy` | `policy` | none | One [policy](../guides/policies.md) or a list |
| `user_id`, `session_id` | `userId`, `sessionId` | none | Defaults for calls that do not name them |
| `on_ask` | `onAsk` | `"wait"` | Or `"raise"` / `"throw"` |
| `approval_handler` | `approvalHandler` | none | Answers requests in your code |
| `approval_timeout` | `approvalTimeoutMs` | 5 minutes | How long a request waits |
| `approval_validity` | `approvalValidityMs` | 5 minutes | How long an unused one-time approval lasts |
| `risk_rules` | `riskRules` | built in | Checked before the built-in rules |
| `evidence` | `evidence` | excerpts | What to store, and for how long |
| `extractor`, `verifier`, `storage` | same | built in | Replace a component |
| `check_links` | `checkLinks` | off | Open cited links |
| `sign_receipts` | `signReceipts` | off | Ed25519 signature |
| `redact_patterns` | `redactPatterns` | built in | Added to the built-in ones |

## Methods

None of these need a server. "Human" methods refuse to run inside an agent's run.

| Python | TypeScript | |
|---|---|---|
| `protect(agent, ...)` | `protect(agent, {...})` | [Wrap an agent](../guides/agents.md) |
| `protect_tool(tool, ...)`, `@tool(...)` | `protectTool(tool, {...})` | [Protect a tool](../guides/tools.md) |
| `execute(spec, fn, args, kwargs)`, `execute_async` | `execute(spec, fn, args)` | Run a function under governance |
| `with execution(agent_id) as run` | `execution({agentId}, async (run) => ...)` | Group calls; `run.finish(output)` makes the receipt |
| `evaluate(action, resource)` | `evaluate(action, resource, identity)` | What policy says now. Authorises nothing |
| `request_consent(action, resource)` | `requestConsent(...)` | Ask ahead of time |
| `resolve_consent(id, decision, principal=)` | `resolveConsent(id, decision, principal)` | Human. Returns the request, grant and one-time token |
| `revoke_consent(id, principal=)` | `revokeConsent(id, principal)` | Applies from the next gate |
| `list_grants()`, `pending_requests()` | `listGrants()`, `pendingRequests()` | |
| `set_policy`, `delete_policy`, `list_policies` | `setPolicy`, `deletePolicy`, `listPolicies` | Changing is human |
| `register_evidence(capture)` | `registerEvidence(capture)` | Record a source your application fetched |
| `verify_claims(claims, evidence)` | `verifyClaims(claims, evidence)` | Check statements without an agent |
| `get_receipt(id)`, `get_audit(id)` | `getReceipt(id)`, `getAudit(id)` | |
| `verify_audit()` | `verifyAudit()` | Check the event chain |
| `export_audit()` | not available; use the command line | |
| `register_plugin(...)`, `set_plugin_enabled(...)` | `registerPlugin(...)`, `setPluginEnabled(...)` | Human. [Plugins](../plugins/README.md) |
| `authorize(action, ...)` | not available; use `execute` | Gate work done by another process |
| `hooks.*`, `subscribe(fn)` | same, camelCase | |
| `otel.attach(governance)` | not available; use `subscribe` | OpenTelemetry spans |
| `close()` | `close()` | Blocks calls that are waiting |

## `GovernedResult`

`output`, `execution_id`, `audit_id`, `status` (`completed`, or `partial` if no receipt could be made), `evidence`, `receipt`, `actions`, `warnings`, `coverage`, `modules`.

## Errors

Everything derives from `GovernanceError` and has a stable `code`. Anything under `GovernanceBlocked` means **the tool did not run**.

| Blocked | Code | | Other | Code |
|---|---|---|---|---|
| `ActionDenied` | `action_denied` | | `ToolTimeout` | `tool_timeout` (it may have run) |
| `ConsentRequired` | `consent_required` | | `RecordingError` | `recording_failed` (**it did run**) |
| `ConsentDenied` | `consent_denied` | | `ConfigurationError` | `configuration_error` |
| `ConsentExpired` | `consent_expired` | | `PolicyValidationError` | `policy_invalid` |
| `ApprovalInvalid` | `approval_invalid` | | `AuthorizationError` | `not_authorized` |
| `PolicyIndeterminate` | `policy_indeterminate` | | `ConsentStateError` | `consent_state` |
| `DuplicateExecution` | `duplicate_execution` | | `NotFoundError` | `not_found` |
| `ContextLost` | `context_lost` | | `PluginError` | `plugin_error` |
| `GovernanceUnavailable` | `governance_unavailable` | | `StorageError`, `IntegrityError`, `IncompatibleVersionError` | `storage_unavailable`, `integrity_failure`, `incompatible_version` |

An exception raised by your own tool reaches you unchanged.

## Command line

`governance-os serve | pending | approve | deny | grants | revoke | policies | set-policy | delete-policy | receipt | verify-audit | export-audit | token`. All accept `--data-dir`; add `--help` for options. Whoever can run it acts as an administrator.

## HTTP

`governance-os serve` describes every endpoint at `/v1/openapi.json`. [Self-hosting](../integrations/self-hosting.md) covers roles and a worked example.

## Formats

JSON Schemas: [event](../../schemas/events/governance-event.schema.json), [policy](../../schemas/policies/policy.schema.json), [request](../../schemas/consent/approval-request.schema.json), [grant](../../schemas/consent/consent-grant.schema.json), [evidence](../../schemas/evidence/evidence-item.schema.json), [claim](../../schemas/evidence/claim.schema.json), [receipt](../../schemas/receipts/evidence-receipt.schema.json), [plugin manifest](../../schemas/policies/plugin-manifest.schema.json).
