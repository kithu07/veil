# Threat model

Governance OS assumes the **model is untrusted** and the **application is trusted**. The model may be confused, manipulated by what it reads, or trying to get around a rule. The program that hosts it is not trying to break its own guard.

## What is trusted

- The host application, and its statement of who the user is
- The operating system, the Python or Node runtime, and installed packages
- Anyone who can read the data directory, run `governance-os`, or hold an admin token
- Plugins registered with `trusted=True`

An agent with a general shell, or a code tool running as the same operating system user, falls outside these assumptions: it can read the keys and approve itself. Run such tools in a container or as another user.

## Threats

"Tests" names the automated test, in `packages/python-core/tests` unless marked TS or MCP. "Remaining risk" is what the design does not solve.

| # | Threat | What stops it | Tests | Remaining risk |
|---|---|---|---|---|
| 1 | **Prompt injection** makes the agent attempt something harmful | The gate looks at the action, not the text. Injected text cannot change policy or approve anything | `test_agent_cannot_govern_itself`; demo scenario | Injection is not detected. An action you have set to `allow` still runs |
| 2 | **Malicious agent** | Management methods refuse to run inside an agent's run. Protected tools hold no ordinary reference to the original | `test_agent_cannot_govern_itself`, `test_no_handle_on_the_unprotected_function` | Code in the same process can use reflection, or import the library directly |
| 3 | **Malicious tool** | It runs only when allowed. Its output is stored as data and never interpreted | `test_malformed_tool_results_do_not_break_the_tool` | Once allowed, a tool can do anything its code does. It can also return false content |
| 4 | **Compromised plugin** | Separate process, empty environment, filtered input, timeouts | `test_isolated_plugin`, `test_misbehaving_plugin_blocks` | It runs as your user, so it can read your files. An in-process plugin is fully trusted |
| 5 | **Forged consent request** | Requests come from the runtime. Agent-written explanations are labelled. Resolving needs a separate principal | `test_users_cannot_resolve_or_revoke_for_others` | A tool author can write a misleading description |
| 6 | **Replayed approval token** | Signed, tied to one request, and used up in the same transaction that starts the action | `test_token_replay_and_binding`, `test_one_approval_many_racers` | |
| 7 | **Unauthorised policy change** | Admin only. Stored policies are signed; any mismatch blocks everything | `test_policy_tampering_blocks_everything` | Whoever has the key can sign. Deleting every policy *and* its metadata looks like a new installation, where the default is to ask |
| 8 | **Leak between users** | Grants, reads and tokens carry a user, checked on every use | `test_users_are_isolated`, `test_reads_inside_a_run_are_limited_to_its_user` | The user ID is whatever the application says |
| 9 | **Leak between agents** | Grants name one agent. Context is kept per thread and task | `test_concurrent_agents_do_not_share_context`, `test_session_duration_persistent_scopes` | Agent IDs are asserted, not proven |
| 10 | **Race during revocation** | Revoking and starting use the same database lock. Once revocation commits, nothing new starts on that grant | `test_nothing_runs_after_revocation_commits` | An action already running is not stopped; the record says so |
| 11 | **Change between check and use** | Arguments are copied. Policy, grant and resource version are checked again in the transaction that starts the action | `test_arguments_cannot_change_while_waiting`, `test_resource_changed_after_approval` | Without `resource_version`, a change to the resource itself is not seen. Opaque objects are not copied. Even with it, a small gap remains between the check and the tool's own work |
| 12 | **Database tampering** | Signed policies and grants. Events are chained by hash and cannot be updated through the SDK's connection | `test_audit_log_is_append_only_and_tampering_is_detected`, `test_forged_grant_row_is_ignored` | The event chain is **not** signed: someone who can write the file could rebuild it, cut off its end, or restore an old copy. Keep `head` elsewhere |
| 13 | **Sensitive data in logs** | Redaction before writing, argument previews only, private file modes | `test_secrets_stay_out_of_the_database`, `test_redaction` | Pattern matching misses unusual secrets. Names and addresses in evidence text are kept unless you use `store="none"` |
| 14 | **Forged evidence** | Every item records who captured it. Evidence from the agent, or echoed from its own input, cannot support a claim | `test_forged_evidence_from_inside_a_run_cannot_support_claims`, `test_agent_cannot_launder_its_own_text_through_a_tool` | An agent that writes to a file and reads it back through another tool can defeat echo detection |
| 15 | **Source substitution** | Content is hashed when retrieved; later changes are flagged | `test_repeated_and_changed_sources` | Nothing shows that the first copy was genuine |
| 16 | **Misleading citation** | A citation counts only if that source was retrieved in the run and its text matches | `test_fabricated_and_irrelevant_citations`, `test_network_citation_checks` | Matching is by words. A false source is reported as support |
| 17 | **Network failure** | Core features use no network. Link checks fail to "not accessible", never to "supported" | `test_network_citation_checks` | |
| 18 | **Going around the middleware** | Copied agents keep only protected tools. Tools used outside a run stop. Coverage lists gaps. The MCP proxy passes only governed calls | `test_tools_called_outside_a_run_fail_closed`, `test_coverage_is_honest`, `test_bypass_attempts_never_reach_the_server` (MCP) | Closures, network libraries and unwrapped objects are out of reach |
| 19 | **Dashboard access** | Listens locally. Signed tokens with roles, an `HttpOnly` same-site cookie, CSRF tokens, `Host` checks, strict content policy | `test_authentication_and_roles`, `test_browser_protections` | No TLS or accounts built in. The sign-in link contains an admin token, so treat it as a password |
| 20 | **Plugin gains rights** | Named grants, no undeclared capabilities, stricter-only decisions, and fixed attribution | `test_registration_rules`, `test_plugin_decides_and_can_be_disabled` | As for 4 |

The TypeScript suite (`packages/typescript-core/tests/security.test.ts`) covers the same ground for its own engine.

This has not been reviewed by an independent security team.
