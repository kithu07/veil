"use client";
import { useState } from "react";
import { AdminOnly } from "@/components/shared";
import { Act, Empty, Loaded, Notice, Page, Section, Status, Table } from "@/components/ui";
import { api, useApi } from "@/lib/api";

type Effect = "allow" | "ask" | "deny";
interface Policy { id?: string; description?: string; level?: string; user?: string; agent?: string; session?: string; default?: Effect; require_approval_at?: string; permissions?: Record<string, Effect | object>; rules?: object[] }
const EFFECTS: Effect[] = ["allow", "ask", "deny"];
const LEVELS = { organization: "Everyone", user: "One user", agent: "One agent", session: "One session" } as Record<string, string>;

function Editor({ start, onClose, onSaved }: { start: Policy; onClose: () => void; onSaved: () => void }) {
  const [draft, setDraft] = useState<Policy>({ level: "organization", ...start });
  const [rows, setRows] = useState<Array<[string, Effect | object]>>(Object.entries(start.permissions ?? { "": "ask" }));
  const [json, setJson] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const level = draft.level ?? "organization";
  const build = (): Policy => Object.fromEntries(Object.entries({ ...draft, permissions: Object.fromEntries(rows.filter(([a]) => a.trim()).map(([a, e]) => [a.trim(), e])) }).filter(([, v]) => v !== "" && v !== undefined)) as Policy;
  const set = (patch: Partial<Policy>) => setDraft({ ...draft, ...patch });
  const asForm = () => { try { const p = JSON.parse(json!) as Policy; setDraft(p); setRows(Object.entries(p.permissions ?? {})); setJson(null); setError(null); } catch (e) { setError(`This is not valid JSON: ${(e as Error).message}`); } };
  const save = async () => {
    const policy = json === null ? build() : (JSON.parse(json) as Policy);
    await api("/policies", { method: "PUT", body: policy });
    onSaved();
  };
  return <div className="sheet grid gap-6 p-6">
    <div className="flex flex-wrap items-center justify-between gap-3"><h2>{start.id ? `Edit ${start.id}` : "New policy"}</h2>
      <button className="link" onClick={() => (json === null ? setJson(JSON.stringify(build(), null, 2)) : asForm())}>{json === null ? "Edit as JSON" : "Back to the form"}</button></div>
    {json !== null ? <textarea aria-label="Policy JSON" className="field min-h-80 font-mono text-sm" spellCheck={false} value={json} onChange={(e) => setJson(e.target.value)} /> : <>
      <div className="grid gap-4 sm:grid-cols-2">
        <label className="grid gap-1 font-semibold">Name<input className="field font-normal" value={draft.id ?? ""} disabled={!!start.id} placeholder="email-rules" onChange={(e) => set({ id: e.target.value })} /></label>
        <label className="grid gap-1 font-semibold">Applies to<select className="field font-normal" value={level} onChange={(e) => set({ level: e.target.value, user: undefined, agent: undefined, session: undefined })}>
          {Object.entries(LEVELS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}{LEVELS[level] ? null : <option value={level}>{level}</option>}</select></label>
        {level === "user" || level === "agent" || level === "session" ? <label className="grid gap-1 font-semibold">{level[0]!.toUpperCase() + level.slice(1)} ID<input className="field font-normal" value={draft[level] ?? ""} onChange={(e) => set({ [level]: e.target.value })} /></label> : null}
      </div>
      <fieldset className="grid gap-2"><legend className="mb-2 font-semibold">Actions</legend>
        {rows.map(([action, effect], i) => <div key={i} className="flex flex-wrap items-center gap-2">
          <input aria-label={`Action ${i + 1}`} className="field max-w-72 font-mono text-sm" placeholder="email.send or email.*" value={action} onChange={(e) => setRows(rows.with(i, [e.target.value, effect]))} />
          {typeof effect === "string" ? <div role="radiogroup" aria-label={`Rule for ${action || `action ${i + 1}`}`} className="flex rounded-[7px] border border-line">{EFFECTS.map((x) => (
            <label key={x} className={`flex min-h-9 cursor-pointer items-center rounded-[6px] px-3 has-focus-visible:outline-2 ${effect === x ? "bg-stub shadow-[0_0_0_1px_var(--carbon)]" : ""}`}><input type="radio" className="sr-only" name={`rule-${i}`} checked={effect === x} onChange={() => setRows(rows.with(i, [action, x]))} />{effect === x ? <Status value={x} /> : <span className="text-muted">{x[0]!.toUpperCase() + x.slice(1)}</span>}</label>))}</div>
            : <span className="text-sm text-muted">Has conditions. Edit as JSON.</span>}
          <button className="link" onClick={() => setRows(rows.toSpliced(i, 1))}>Remove</button></div>)}
        <div><button className="btn" onClick={() => setRows([...rows, ["", "ask"]])}>Add an action</button></div>
        {draft.rules?.length ? <p className="text-sm text-muted">{draft.rules.length} detailed rule{draft.rules.length > 1 ? "s" : ""} will be kept. Edit as JSON to change them.</p> : null}</fieldset>
      <div className="grid gap-4 sm:grid-cols-2">
        <label className="grid gap-1 font-semibold">Anything not listed<select className="field font-normal" value={draft.default ?? ""} onChange={(e) => set({ default: (e.target.value || undefined) as Effect })}><option value="">Leave to other policies, then ask</option><option value="ask">Ask</option><option value="deny">Deny</option><option value="allow">Allow</option></select></label>
        <label className="grid gap-1 font-semibold">Always ask when risk is at least<select className="field font-normal" value={draft.require_approval_at ?? ""} onChange={(e) => set({ require_approval_at: e.target.value || undefined })}><option value="">Never</option>{["LOW", "MEDIUM", "HIGH", "CRITICAL"].map((r) => <option key={r} value={r}>{r[0] + r.slice(1).toLowerCase()}</option>)}</select></label>
      </div></>}
    {error ? <p role="alert" className="text-bad">{error}</p> : null}
    <div className="flex flex-wrap gap-2"><Act className="btn btn-main" run={save}>Save policy</Act><button className="btn" onClick={onClose}>Discard changes</button></div>
  </div>;
}

function Policies() {
  const found = useApi<{ policies: Array<{ source: string; version: number | null; policy: Policy; agent_id?: string }>; problem: string | null }>("/policies");
  const risk = useApi<{ rules: Array<[string, string]> | Record<string, string>; default: string }>("/risk", 0);
  const [editing, setEditing] = useState<Policy | null>(null);
  const target = (p: Policy) => p.agent ? `Agent ${p.agent}` : p.user ? `User ${p.user}` : p.session ? `Session ${p.session}` : LEVELS[p.level ?? "organization"] ?? "One tool";
  const riskRows = risk.data ? (Array.isArray(risk.data.rules) ? risk.data.rules : Object.entries(risk.data.rules)).map((r: any) => (Array.isArray(r) ? r : [r.pattern, r.level])) : [];
  return <Page title="Policies" intro="Allow, ask or deny. A deny anywhere wins, and anything no policy mentions needs approval." actions={editing ? null : <button className="btn btn-main" onClick={() => setEditing({})}>New policy</button>}>
    {found.data?.problem ? <Notice tone="bad"><strong>Policies cannot be trusted, so every action is blocked.</strong> {found.data.problem}</Notice> : null}
    {editing ? <Editor key={editing.id ?? "new"} start={editing} onClose={() => setEditing(null)} onSaved={() => { setEditing(null); void found.reload(); }} /> : null}
    <Loaded from={found}>{({ policies }) => policies.length ? <div className="grid gap-4">{policies.map(({ source, version, policy: p, agent_id }) => (
      <article key={`${source}${p.id}`} className="sheet p-5"><div className="flex flex-wrap items-start justify-between gap-3">
        <div><h2>{p.id}</h2><p className="text-sm text-muted">{target(p)} · {source === "code" ? `set in code by ${agent_id}, so it can only be changed there` : `version ${version}`}</p>{p.description ? <p>{p.description}</p> : null}</div>
        {source === "stored" ? <div className="flex gap-2"><button className="btn" onClick={() => { setEditing(p); scrollTo({ top: 0 }); }}>Edit</button><Act className="btn btn-bad" confirm="Delete for good?" run={async () => { await api(`/policies/${encodeURIComponent(p.id!)}`, { method: "DELETE" }); await found.reload(); }}>Delete</Act></div> : null}</div>
        <ul className="mt-4 grid gap-x-8 gap-y-1.5 sm:grid-cols-2">{[...Object.entries(p.permissions ?? {}), ...(p.rules ?? []).map((r: any) => [r.action ?? "*", r] as [string, any])].map(([a, e], i) => (
          <li key={i} className="flex items-baseline justify-between gap-4 border-b border-line py-1"><code className="wrap-anywhere">{a}{typeof e === "object" && (e as any).resource && (e as any).resource !== "*" ? ` on ${(e as any).resource}` : ""}</code><Status value={typeof e === "string" ? e : (e as any).effect} /></li>))}
          {p.default ? <li className="flex items-baseline justify-between gap-4 border-b border-line py-1"><span>Anything else</span><Status value={p.default} /></li> : null}</ul></article>))}</div>
      : <Empty title="No policies yet">Until you add one, every action needs approval.</Empty>}</Loaded>
    {riskRows.length ? <Section title="Risk levels"><p className="max-w-2xl text-muted">Risk comes from the action's name, first match wins, and is a hint for the person approving. It never allows anything by itself.</p>
      <details className="sheet px-5 py-3"><summary className="cursor-pointer font-semibold">Show the {riskRows.length} built-in rules</summary><div className="pt-3"><Table label="Risk rules" head={["Action name matches", "Risk"]} rows={riskRows.map(([a, l]: any, i: number) => ({ key: String(i), cells: [<code key="a">{a}</code>, l] }))} /></div></details></Section> : null}
  </Page>;
}
export default function Guarded() { return <AdminOnly><Policies /></AdminOnly>; }
