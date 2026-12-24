"use client";
import { useState } from "react";
import { Act, Code, Facts, Loaded, Page, Section, Table, When } from "@/components/ui";
import { api, useApi, useIsAdmin } from "@/lib/api";

const PYTHON = `from governance_os import Governance

governance = Governance(modules=["consent", "proof"], mode="local")

# your_agent is any object with a run method and a "tools" dict or list
agent = governance.protect(your_agent)
result = agent.run("Prepare my report")

print(result.output, result.evidence, result.audit_id)`;
const TYPESCRIPT = `import { Governance } from "@governance-os/core";

const governance = new Governance({ modules: ["consent", "proof"], mode: "local" });

const agent = governance.protect(yourAgent);
const result = await agent.run({ input: "Prepare my report" });

console.log(result.output, result.evidence, result.auditId);`;
const TOOL = `email = governance.protect_tool(
    email_tool,
    permissions={"send": "ask", "read": "allow", "delete": "deny"},
)`;
const REACT = `import { ConsentPrompt } from "@governance-os/react-consent-ui";
import "@governance-os/react-consent-ui/styles.css";

<ConsentPrompt request={request} onApprove={approve} onDeny={deny} />`;

function Diagnostics() {
  const events = useApi<any[]>("/events?limit=25");
  return <Section title="Latest events"><Loaded from={events}>{(rows) => <Table label="Latest events" head={["When", "Event", "Agent", "Outcome"]} rows={rows.map((e) => ({ key: e.id, cells: [<When key="w" at={e.timestamp} />, <code key="t">{e.type}</code>, e.agent_id ?? "", e.outcome ?? ""] }))} />}</Loaded></Section>;
}
function NewToken() {
  const [form, setForm] = useState({ role: "approver", id: "" });
  const [token, setToken] = useState<string | null>(null);
  return <Section title="Access tokens"><div className="sheet grid gap-4 p-6"><p className="max-w-2xl text-muted">Approver tokens let one person answer their own requests. Agent tokens can ask, but can never approve. Tokens last one hour and are shown once.</p>
    <div className="flex flex-wrap items-end gap-3"><label className="grid gap-1 font-semibold">For<select className="field font-normal" value={form.role} onChange={(e) => { setForm({ ...form, role: e.target.value }); setToken(null); }}><option value="approver">A person</option><option value="agent">An agent</option></select></label>
      <label className="grid gap-1 font-semibold">{form.role === "agent" ? "Agent ID" : "User ID"}<input className="field font-normal" value={form.id} onChange={(e) => setForm({ ...form, id: e.target.value })} /></label>
      <Act className="btn btn-main" run={async () => setToken((await api<{ token: string }>("/tokens", { body: { role: form.role, [form.role === "agent" ? "agent_id" : "user_id"]: form.id || undefined } })).token)}>Create token</Act></div>
    {token ? <Code label="New token" text={token} /> : null}</div></Section>;
}
export default function Developer() {
  const admin = useIsAdmin();
  const health = useApi<any>("/health", 0);
  const key = useApi<any>("/signing-key", 0);
  return <Page title="Developer" intro="Connect an agent, embed approvals in your own app, and see how this server is running.">
    <Section title="Wrap an agent"><div className="grid gap-4 lg:grid-cols-2"><Code label="Python" text={PYTHON} /><Code label="TypeScript" text={TYPESCRIPT} /></div>
      <p className="text-muted">Run it with the same data directory as this server, and it appears under Agents.</p></Section>
    <Section title="Protect a single tool"><Code label="Python" text={TOOL} /></Section>
    <Section title="Ask for permission in your own app"><Code label="React" text={REACT} /></Section>
    {admin ? <NewToken /> : null}
    <Section title="This server"><div className="sheet p-6"><Facts items={[["Status", health.data ? "Running" : health.error ?? "Checking"], ["Version", health.data?.version ?? ""], ["API", <a key="a" className="link" href="/v1/openapi.json">{health.data?.api_version ?? "v1"} reference (OpenAPI)</a>], ["Receipt signing key", <code key="k" className="wrap-anywhere">{key.data?.public_key ?? ""}</code>]]} /></div></Section>
    {admin ? <Diagnostics /> : null}</Page>;
}
