"use client";
import { useState, type FormEvent } from "react";
import { ConsentPrompt, type ConsentAnswer } from "@governance-os/react-consent-ui";
import { AdminOnly } from "@/components/shared";
import { Facts, Notice, Page, Section, Status } from "@/components/ui";
import { api, useApi } from "@/lib/api";

function Playground() {
  const agents = useApi<any[]>("/agents", 0);
  const [ask, setAsk] = useState({ agent_id: "", user_id: "", action: "email.send", resource: "email:someone@example.com" });
  const [result, setResult] = useState<{ asked: typeof ask; decision: any; expires: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [answer, setAnswer] = useState<ConsentAnswer | null>(null);
  const submit = async (e: FormEvent) => {
    e.preventDefault(); setAnswer(null);
    try { setResult({ asked: ask, decision: await api("/evaluate", { body: Object.fromEntries(Object.entries(ask).filter(([, v]) => v)) }), expires: new Date(Date.now() + 300_000).toISOString() }); setError(null); } catch (x) { setError((x as Error).message); }
  };
  const field = (name: keyof typeof ask, label: string, list?: string) => <label className="grid gap-1 font-semibold">{label}<input className="field font-normal" list={list} value={ask[name]} required={name === "action"} onChange={(e) => setAsk({ ...ask, [name]: e.target.value })} /></label>;
  return <Page title="Try a request" intro="See what your current policies would decide. Nothing is run, and no permission is given.">
    <form onSubmit={submit} className="sheet grid gap-4 p-6 sm:grid-cols-2">{field("action", "Action")}{field("resource", "On")}{field("agent_id", "Agent ID (optional)", "agents")}{field("user_id", "User ID (optional)")}
      <datalist id="agents">{agents.data?.map((a) => <option key={a.id} value={a.id} />)}</datalist><div><button className="btn btn-main">Check the policy</button></div></form>
    {error ? <Notice tone="bad">{error}</Notice> : null}
    {result ? <><Section title="Decision"><div className="sheet p-6" role="status"><Facts items={[["Result", <Status key="s" value={result.decision.effect} />], ["Risk", result.decision.risk], ["Why", result.decision.reason]]} /></div></Section>
      {result.decision.effect === "ASK" ? <Section title="What the person would see"><p className="text-muted">A preview of the embeddable prompt. Fields a developer has not filled in say so.</p>
        <ConsentPrompt key={result.expires} headingLevel={3} request={{ id: result.expires, agent_id: result.asked.agent_id || "Your agent", session_id: "preview", action: result.asked.action, resource: result.asked.resource, risk: result.decision.risk, expires_at: result.expires }} onApprove={(a) => setAnswer(a)} onDeny={(a) => setAnswer(a)} />
        {answer ? <p>Your handler would receive <code>{JSON.stringify(answer)}</code></p> : null}</Section> : null}</> : null}
  </Page>;
}
export default function Guarded() { return <AdminOnly><Playground /></AdminOnly>; }
