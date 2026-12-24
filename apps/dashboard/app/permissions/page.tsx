"use client";
import { Act, Empty, Loaded, Page, Section, Status, Table, When } from "@/components/ui";
import { api, useApi } from "@/lib/api";

const KIND: Record<string, string> = { once: "One time", session: "One session", duration: "Limited time", persistent: "Until revoked" };
export default function Permissions() {
  const grants = useApi<any[]>("/grants");
  const table = (rows: any[], active: boolean) => <Table label={active ? "Active permissions" : "Ended permissions"} head={["Agent", "May run", "On", "Lasts", "Given by", active ? "Expires" : "State", ...(active ? [""] : [])]}
    rows={rows.map((g) => ({ key: g.id, cells: [<span key="a" className="font-semibold">{g.agent_id}</span>, <code key="c">{g.action}</code>, <><code className="wrap-anywhere">{g.resource_scope}</code>{g.resource_match === "pattern" ? <small className="block text-muted">Pattern</small> : null}</>, KIND[g.kind] ?? g.kind, g.granted_by,
      active ? (g.expires_at ? <When key="e" at={g.expires_at} /> : g.kind === "session" ? "With the session" : "Never") : <Status key="s" value={g.state} />, ...(active ? [<Act key="r" className="btn btn-bad" confirm="Revoke now?" run={async () => { await api(`/grants/${g.id}/revoke`, { body: {} }); await grants.reload(); }}>Revoke</Act>] : [])] }))} />;
  return <Page title="Permissions" intro="What people have agreed to. Revoking takes effect before the agent's next action; it cannot undo one already done.">
    <Loaded from={grants} empty={<Empty title="No permissions have been given">When you approve a request, it is listed here for as long as it lasts.</Empty>}>{(all) => { const [on, off] = [all.filter((g) => g.state === "active"), all.filter((g) => g.state !== "active")]; return <>
      <Section title="Active">{on.length ? table(on, true) : <Empty title="None are active right now" />}</Section>
      {off.length ? <Section title="Ended">{table(off, false)}</Section> : null}</>; }}</Loaded></Page>;
}
