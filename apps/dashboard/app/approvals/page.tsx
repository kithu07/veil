"use client";
import type { ConsentRequest } from "@governance-os/react-consent-ui";
import { Permit } from "@/components/shared";
import { Empty, Loaded, Page, Section, Status, Table, When } from "@/components/ui";
import { useApi } from "@/lib/api";

export default function Approvals() {
  const pending = useApi<ConsentRequest[]>("/requests?status=pending", 2000);
  const all = useApi<any[]>("/requests?limit=100");
  const history = all.data?.filter((r) => r.status !== "pending");
  return (
    <Page title="Approvals" intro="An agent stops here until you answer. If nobody answers in time, the action does not happen.">
      <Loaded from={pending} empty={<Empty title="No requests are waiting">New ones appear here as soon as an agent asks.</Empty>}>{(rows) => <div className="grid gap-5">{rows.map((r) => <Permit key={r.id} request={r} onDone={() => { void pending.reload(); void all.reload(); }} />)}</div>}</Loaded>
      <Section title="Answered">
        <Loaded from={{ ...all, data: history }} empty={<Empty title="No answers yet" />}>{(rows) => <Table label="Answered requests" head={["Answer", "Agent", "Action", "On", "By", "When"]}
          rows={rows.map((r) => ({ key: r.id, cells: [<Status key="s" value={r.status} />, r.agent_name ?? r.agent_id, <code key="a">{r.action}</code>, <code key="o" className="wrap-anywhere">{r.resource}</code>, <>{r.resolved_by}{r.resolution_reason ? <small className="block text-muted">{r.resolution_reason}</small> : null}</>, <When key="t" at={r.resolved_at} />] }))} />}</Loaded>
      </Section>
    </Page>);
}
