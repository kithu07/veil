"use client";
import { useState } from "react";
import { ById, Executions, type ExecutionRow } from "@/components/shared";
import { Act, Empty, Facts, Loaded, Notice, Page, Section, Status, To, When } from "@/components/ui";
import { api, useApi, useIsAdmin } from "@/lib/api";

const LABEL: Record<string, string> = {
  AGENT_STARTED: "Agent started", AGENT_FINISHED: "Agent finished", AGENT_FAILED: "Agent failed", TOOL_REQUESTED: "Tool requested", POLICY_EVALUATED: "Policy checked", CONSENT_REQUESTED: "Permission requested",
  CONSENT_APPROVED: "Permission given", CONSENT_DENIED: "Permission refused", CONSENT_REVOKED: "Permission revoked", CONSENT_EXPIRED: "Permission request closed", ACTION_ALLOWED: "Action allowed to start", ACTION_BLOCKED: "Action blocked",
  ACTION_EXECUTED: "Action done", ACTION_FAILED: "Action failed", SOURCE_RETRIEVED: "Source captured", EVIDENCE_GENERATED: "Evidence compiled", EVIDENCE_FAILED: "Evidence missing", CLAIM_EXTRACTED: "Statement found", CLAIM_VERIFIED: "Statement checked",
  RECEIPT_CREATED: "Receipt created", RECEIPT_FAILED: "Receipt failed", PLUGIN_EVENT: "Plugin note", PLUGIN_ERROR: "Plugin failed", POLICY_CHANGED: "Policy changed" };
const BAD = new Set(["ACTION_BLOCKED", "ACTION_FAILED", "AGENT_FAILED", "CONSENT_DENIED", "EVIDENCE_FAILED", "RECEIPT_FAILED", "PLUGIN_ERROR"]);

function Verify() {
  const [result, set] = useState<any>(null);
  return <div className="flex flex-wrap items-center gap-3">
    {result ? <span role="status" className={result.valid ? "text-ok" : "text-bad"}>{result.valid ? `Log is intact: ${Number(result.events).toLocaleString()} events verified` : `The log was altered at event ${result.broken_at_seq}. Later entries cannot be trusted.`}</span> : null}
    <Act run={async () => set(await api("/audit/verify"))}>Check log for tampering</Act><a className="btn" href="/v1/audit/export" download>Export</a></div>;
}
function List() {
  const rows = useApi<ExecutionRow[]>("/executions?limit=200");
  const admin = useIsAdmin();
  return <Page title="Activity" intro="Every governed run, newest first." actions={admin ? <Verify /> : <a className="btn" href="/v1/audit/export" download>Export</a>}>
    <Loaded from={rows} empty={<Empty title="No runs recorded" />}>{(r) => <Executions rows={r} />}</Loaded></Page>;
}
function Detail({ id }: { id: string }) {
  const run = useApi<{ execution: ExecutionRow; events: any[]; receipts: string[] }>(`/executions/${id}`);
  const [everything, setEverything] = useState(false);
  const quiet = new Set(["CLAIM_EXTRACTED", "EVIDENCE_GENERATED", "TOOL_REQUESTED"]);
  return <Page title={run.data ? `${run.data.execution.agent_id} run` : "Run"} intro={<To href="/activity">All activity</To>}>
    <Loaded from={run}>{({ execution: e, events, receipts }) => <>
      <div className="sheet p-6"><Facts items={[["Result", <Status key="s" value={e.status} />], ["Started", <When key="w" at={e.started_at} />], ["Took", e.ended_at ? `${(Date.parse(e.ended_at) - Date.parse(e.started_at)).toLocaleString()} ms` : "Still running"],
        ["User", e.user_id ?? "Not given"], ["Audit ID", <code key="i">{e.id}</code>], ["Receipt", receipts.length ? receipts.map((r) => <To key={r} href={`/receipts?id=${r}`}>Open receipt</To>) : "None"]]} /></div>
      {e.warnings?.map((w) => <Notice key={w} tone="wait">{w}</Notice>)}
      <Section title="What happened" aside={<label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={everything} onChange={(x) => setEverything(x.target.checked)} />Show every event</label>}>
        <ol className="sheet divide-y divide-line">{events.filter((x) => everything || !quiet.has(x.type)).map((x) => (
          <li key={x.id} className="grid gap-x-6 gap-y-1 px-5 py-3 sm:grid-cols-[7rem_13rem_1fr]">
            <time className="text-sm text-muted tabular-nums" dateTime={x.timestamp} title={x.timestamp}>{new Date(x.timestamp).toLocaleTimeString(undefined, { hour12: false })}.{x.timestamp.slice(20, 23)}</time>
            <span className={`font-semibold ${BAD.has(x.type) ? "text-bad" : ""}`}>{LABEL[x.type] ?? x.type}</span>
            <div className="min-w-0 wrap-anywhere">{x.action ? <code>{x.action}</code> : null}{x.resource ? <> <span className="text-muted">on</span> <code>{x.resource}</code></> : null}
              {x.type === "CLAIM_VERIFIED" ? <Status value={x.outcome} /> : null}
              {x.metadata?.reason || x.metadata?.message ? <p className="text-sm text-muted">{x.metadata.reason ?? x.metadata.message}</p> : null}
              {everything ? <details className="mt-1 text-sm"><summary className="cursor-pointer text-carbon">Raw event</summary><pre className="overflow-x-auto pt-2">{JSON.stringify(x, null, 2)}</pre></details> : null}</div>
          </li>))}</ol>
      </Section></>}</Loaded></Page>;
}
export default function Activity() { return <ById list={<List />} detail={(id) => <Detail id={id} />} />; }
