"use client";
import type { ConsentRequest } from "@governance-os/react-consent-ui";
import { ClaimBar, Executions, Permit, type ExecutionRow, type Summary } from "@/components/shared";
import { Empty, Loaded, Notice, Page, Section, Table, To, When } from "@/components/ui";
import { useApi, useIsAdmin } from "@/lib/api";

interface Overview { agents: number | null; pending: number; allowed: number; blocked: number; executed: number; failed: number; receipts: number; claims: Summary; claims_window: number; plugin_errors: number; active_grants: number }

export default function OverviewPage() {
  const admin = useIsAdmin();
  const overview = useApi<Overview>("/overview");
  const requests = useApi<ConsentRequest[]>("/requests?status=pending");
  const executions = useApi<ExecutionRow[]>("/executions?limit=8");
  const blocked = useApi<any[]>("/events?type=ACTION_BLOCKED&limit=5");
  const policies = useApi<{ problem: string | null }>(admin ? "/policies" : null, 15000);
  const plugins = useApi<any[]>(admin ? "/plugins" : null, 15000);
  const waiting = requests.data?.length;
  const failing = plugins.data?.filter((p) => p.last_error) ?? [];
  return (
    <Page title={waiting === undefined ? "Overview" : waiting === 0 ? "Nothing is waiting for you" : waiting === 1 ? "One request is waiting for you" : `${waiting} requests are waiting for you`}>
      {policies.data?.problem ? <Notice tone="bad"><strong>Every action is being blocked.</strong> {policies.data.problem} <To href="/policies">Open policies</To></Notice> : null}
      {failing.map((p) => <Notice key={p.id} tone="bad"><strong>{p.name} is failing.</strong> {p.last_error} <To href="/plugins">Open plugins</To></Notice>)}
      {requests.data?.length ? <div className="grid gap-5">{requests.data.slice(0, 2).map((r) => <Permit key={r.id} request={r} onDone={requests.reload} />)}
        {requests.data.length > 2 ? <p><To href="/approvals">See all {requests.data.length} requests</To></p> : null}</div> : null}
      <Loaded from={overview}>{(o) => (
        <div className="sheet">
          <dl className="grid grid-cols-2 gap-x-6 gap-y-4 p-6 sm:grid-cols-3 lg:grid-cols-6">
            {([["Actions allowed", o.allowed, "/activity"], ["Actions blocked", o.blocked, "/activity"], ["Actions failed", o.failed, "/activity"], ["Active permissions", o.active_grants, "/permissions"], ["Receipts", o.receipts, "/receipts"], ...(o.agents === null ? [] : [["Agents", o.agents, "/agents"]])] as Array<[string, number, string]>).map(([label, n, href]) => (
              <div key={label} className="flex flex-col-reverse justify-end"><dt className="text-sm"><To href={href}>{label}</To></dt><dd className="text-2xl font-bold tabular-nums">{n.toLocaleString()}</dd></div>))}
          </dl>
          <div className="perforated grid gap-3 p-6">
            <h2>{o.claims.total_claims ? `${o.claims.total_claims.toLocaleString()} statements checked against evidence` : "No statements checked yet"}</h2>
            {o.claims.total_claims ? <ClaimBar summary={o.claims} /> : <p className="text-muted">When an agent finishes with the proof module on, each statement in its answer is compared with the sources it retrieved.</p>}
            {o.claims_window >= 1000 ? <p className="text-sm text-muted">Based on the latest 1,000 receipts.</p> : null}
          </div>
        </div>)}</Loaded>
      <Section title="Recent runs" aside={<To href="/activity">All activity</To>}>
        <Loaded from={executions} empty={<Empty title="No agent has run yet">Wrap an agent with the SDK and run it. It appears here within a few seconds. <To href="/developer">See how to set it up</To></Empty>}>{(rows) => <Executions rows={rows} />}</Loaded>
      </Section>
      {blocked.data?.length ? <Section title="Recently blocked">
        <Table label="Blocked actions" head={["Action", "On", "Reason", "When"]} rows={blocked.data.map((e) => ({ key: e.id, cells: [<code key="a">{e.action}</code>, <code key="r" className="wrap-anywhere">{e.resource}</code>, e.metadata.reason, <When key="t" at={e.timestamp} />] }))} />
      </Section> : null}
    </Page>);
}
