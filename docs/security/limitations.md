# Limitations

Read this before you rely on Governance OS.

## It is a guard inside your program, not a sandbox

- It governs the tools you route through it. It cannot see network calls, files, subprocesses or objects your agent reaches another way.
- Code running in the same process can get around it. So can anything able to read the data directory, including an agent with a shell.
- Plugins in a separate process are contained, but not sandboxed by the operating system.

For untrusted code, use a container, a separate user, or a service on another machine.

## Consent

- An action that has started is not stopped by a revocation, a policy change or a timeout.
- Hooks and plugins run once, before any wait for approval. Policy and grants are checked again at the gate.
- Session, duration and persistent approvals cover an action on a resource, with **any** arguments. Only one-time approvals fix the arguments.
- Symbolic links and percent-encoding in resource names are not resolved. Do that in your resource function.
- Two identical calls that need approval create two requests.
- Risk levels come from names, so they are a hint for people and not a control.

## Proof

- `SUPPORTED` means a retrieved source says so. It does not mean true.
- The built-in checker compares words and figures, in English. It misses paraphrase, and can be fooled by careful wording.
- Some statements are not picked out at all.
- Streams are not captured as evidence.
- A hash or signature shows a receipt is unchanged, not that it is correct.

## Records

- The event log reveals edits, but someone with write access to the file could rebuild, shorten or replace it. Export its `head` to somewhere they cannot reach.
- Redaction can miss secrets.

## Not implemented

- Adapters for CrewAI, AutoGen, the OpenAI Agents SDK, Vercel AI SDK, Gmail, GitHub and similar. Use `protect_tool` around your own client.
- MCP over HTTP, and receipts from the MCP proxy
- Remote mode, multi-machine storage, single sign-on, notifications by email, chat or webhook
- In TypeScript: `authorize`, `export_audit`, and OpenTelemetry
- LangChain tools that return artifacts
- Per-token revocation
- Published packages and a Docker image

## Not tested

Windows, Bun, Deno, other Python or Node versions than those [listed](../getting-started/installation.md), and heavy multi-process load.
