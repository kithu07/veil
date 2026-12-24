# What happens when something goes wrong

The rule: **before** the tool runs, any failure blocks it. **After** it runs, a failure is reported and never presented as success.

## Consent

| Situation | Result |
|---|---|
| Approval request expires | `ConsentExpired`. The tool does not run |
| Person denies | `ConsentDenied`. The tool does not run |
| Person closes the window | Not an answer. The request waits, then expires |
| Revoked while the action runs | The action finishes, and the record notes the revocation. The next call is blocked |
| Agent retries | Each call is judged again. A used one-time approval does not count twice |
| Duplicate request | Two requests, unless you set `idempotency_key`; then the second call raises `DuplicateExecution` |
| Two agents want the same resource | Decided separately. An approval for one does not cover the other |
| Policy changes mid-session | Applies at the next gate, including to calls already waiting |
| Policy cannot be read or evaluated | `PolicyIndeterminate`. The tool does not run |
| Plugin crashes or times out | Before the action, it blocks. After, a warning and a recorded failure |
| Tool times out | `ToolTimeout`. Recorded as *outcome unknown*, and its idempotency key stays used |
| Agent uses a tool outside its run | `ContextLost`. The tool does not run |
| Approval token reused | `ApprovalInvalid` |
| Resource changes after approval | `ApprovalInvalid`, if `resource_version` is set |

## Proof

| Situation | Result |
|---|---|
| Cited link unavailable | Marked not accessible, with the reason. Only when `check_links` is on |
| Source content changed since last time | The new evidence is marked `changed_since` |
| Link redirects | Followed up to five times, each address checked again, and listed |
| Fabricated citation | Marked as never retrieved. The claim is not supported by it |
| Citation real but irrelevant | The citation is noted, and the claim stays unsupported |
| Sources disagree | `CONTRADICTED` with `conflict: true` if any source agrees |
| Claim cannot be checked | `UNVERIFIABLE` or `INSUFFICIENT_EVIDENCE` |
| Finding claims fails | A receipt is still issued, with the failure under `errors` |
| Evidence is incomplete | Marked as a snippet or truncated, which limits what it can support |
| Tool returns malformed data | The agent gets the tool's result unchanged. What can be read is recorded |
| No citations | Statements are still compared with everything retrieved |
| Same source retrieved twice | One evidence item, two events |
| Agent fails part-way | The agent's error is raised, and a receipt marked partial is kept |
| Receipt cannot be created | The output is returned with `status: "partial"`, no receipt, and a warning |

## Both

| Situation | Result |
|---|---|
| Only one module on | The other does nothing. The result's `modules` says which were on |
| No modules on | `ConfigurationError` at start-up |
| Database unavailable before the action | `GovernanceUnavailable`. The tool does not run |
| Database unavailable after the action | `RecordingError`, carrying the tool's real result |
| Plugin for another API version | Refused at registration |
| Data from another SDK version | `IncompatibleVersionError` at start-up. Nothing is changed |
| Application closes while waiting | The call is blocked. After a crash, the request expires on its own |
| Several runs at once | Each has its own context, evidence and receipt |
