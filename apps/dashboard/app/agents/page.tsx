"use client";
import { AdminOnly } from "@/components/shared";
import { Empty, Facts, Loaded, Page, Status, To, When } from "@/components/ui";
import { useApi } from "@/lib/api";

function Agents() {
  const agents = useApi<any[]>("/agents");
  return <Page title="Agents" intro="Agents register themselves when the SDK wraps them. The lists show what the SDK controls, and what it could see but cannot control.">
    <Loaded from={agents} empty={<Empty title="No agents have been wrapped"><To href="/developer">See how to wrap one</To></Empty>}>{(rows) => <div className="grid gap-4">{rows.map((a) => (
      <article key={a.id} className="sheet grid gap-5 p-6"><h2>{a.name}</h2>
        <Facts items={[["ID", <code key="i">{a.id}</code>], ["SDK", a.sdk === "typescript" ? "TypeScript" : "Python"], ["Modules", (a.modules ?? []).join(" and ") || "None"], ...(a.updated_at || a.registered_at ? [["Last registered", <When key="w" at={a.updated_at ?? a.registered_at} />] as [string, any]] : [])]} />
        <div className="grid gap-6 md:grid-cols-2">
          <div><h3 className="mb-1 font-semibold text-ok">Governed tools</h3>{a.coverage.protected.length ? <ul className="grid gap-1">{a.coverage.protected.map((t: string) => <li key={t}><code>{t}</code></li>)}</ul> : <p className="text-muted">None. This agent&apos;s tool calls are not governed.</p>}</div>
          <div><h3 className="mb-1 font-semibold text-wait">Not governed</h3>{a.coverage.unprotected.length ? <ul className="grid gap-1">{a.coverage.unprotected.map((t: string) => <li key={t} className="wrap-anywhere">{t}</li>)}</ul> : <p className="text-muted">Nothing found.</p>}
            {a.coverage.notes.map((n: string) => <p key={n} className="mt-2 text-sm text-muted">{n}</p>)}</div></div>
        {(a.code_policies ?? []).filter((p: any) => p.id === `agent-code:${a.id}`).map((p: any) => <div key={p.id}><h3 className="mb-1 font-semibold">Permissions set in code</h3><ul className="flex flex-wrap gap-x-8 gap-y-1">{Object.entries(p.permissions ?? {}).map(([k, v]) => <li key={k} className="flex gap-2"><code>{k}</code><Status value={typeof v === "string" ? v : (v as any).effect} /></li>)}</ul></div>)}
      </article>))}</div>}</Loaded></Page>;
}
export default function Guarded() { return <AdminOnly><Agents /></AdminOnly>; }
