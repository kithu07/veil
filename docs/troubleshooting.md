# Troubleshooting

| You see | Why, and what to do |
|---|---|
| The program stops and nothing happens | A call is waiting for approval. The log line names the request. Answer in the dashboard or with `governance-os approve <id>`, or use `on_ask="raise"` |
| `consent_required` for everything | No policy allows the action, and the default is to ask. Check with `governance.evaluate("the.action").reason` |
| My approval was not used | A one-time approval covers exact arguments, resource, user and session. Approve for a session or a duration if they vary |
| `approval_invalid` | The token was used, altered, expired or belongs to another request, or the resource changed after approval |
| `context_lost` | A tool from a wrapped agent was called outside `agent.run`, or on a thread the agent started. Wrap the thread's function with `propagate` |
| `duplicate_execution` | That idempotency key already ran, or timed out with an unknown outcome. Check the real system, then use a new key |
| `policy_indeterminate`: "fail their integrity check" | Stored policies were edited outside the SDK, or the `keys` folder does not match the database. Restore the matching folder from backup |
| `incompatible_version` | A newer SDK created the data directory. Upgrade this one |
| `recording_failed` | The tool **did run**, but the result could not be recorded. It is on the exception as `result`. Do not retry blindly |
| `governance_unavailable` | The store could not be written, so nothing ran. Check disk space and permissions |
| Everything is `INSUFFICIENT_EVIDENCE` | See `result.evidence`. If it is empty, the tools are not wrapped: check `agent.coverage`. If not, the answer is probably a paraphrase, which the built-in checker does not recognise |
| The dashboard says it was not included | Run `npm install && npm run build`, then reinstall the Python package |
| The dashboard is empty | The server and your program use different data directories. Pass the same `--data-dir` |
| `unrecognised Host header` | Add the name with `--allow-host` |
| `ExperimentalWarning: SQLite` in Node | Harmless |
| Import error for `cryptography` | Signing needs the extra: `pip install "./packages/python-core[signing]"` |
