"use client";
import { ConsentPrompt, type ConsentRequest } from "@governance-os/react-consent-ui";
import { useSearchParams } from "next/navigation";
import { Suspense, type ReactNode } from "react";
import { api, useIsAdmin, useSession } from "@/lib/api";
import { ShortId, Status, Table, To, When } from "./ui";

export const Permit = ({ request, onDone }: { request: ConsentRequest; onDone: () => void }) => {
  const answer = async (body: object) => { await api(`/requests/${request.id}/resolve`, { body }); setTimeout(onDone, 1200); };
  return <ConsentPrompt request={request} onApprove={answer} onDeny={answer} headingLevel={3} className="max-w-none!" />;
};

export interface ExecutionRow { id: string; agent_id: string; user_id: string | null; status: string; started_at: string; ended_at?: string; receipt_id?: string | null; warnings?: string[]; sdk?: string; modules?: string[] }
export const Executions = ({ rows }: { rows: ExecutionRow[] }) => (
  <Table label="Executions" head={["Agent", "Result", "Started", "User", "Receipt", "Details"]} rows={rows.map((e) => ({ key: e.id, cells: [
    <span key="a" className="font-semibold">{e.agent_id}</span>, <Status key="s" value={e.status} />, <When key="t" at={e.started_at} />, e.user_id ?? <span key="u" className="text-muted">Not given</span>,
    e.receipt_id ? <To key="r" href={`/receipts?id=${e.receipt_id}`}>Receipt</To> : <span key="r" className="text-muted">None</span>, <To key="d" href={`/activity?id=${e.id}`}>Timeline</To>] }))} />);

export interface Summary { total_claims: number; supported: number; partially_supported: number; contradicted: number; unverified: number }
const PARTS: Array<[keyof Summary, string, string]> = [["supported", "Supported", "var(--ok)"], ["partially_supported", "Partly supported", "var(--wait)"], ["contradicted", "Contradicted", "var(--bad)"], ["unverified", "Not verified", "var(--muted)"]];
/** Proportions of claims. The list beneath carries every value, so nothing depends on colour or hovering. */
export function ClaimBar({ summary }: { summary: Summary }) {
  const total = summary.total_claims;
  return <div className="grid gap-3">
    <div className="flex h-3 gap-0.5" aria-hidden>{PARTS.filter(([k]) => summary[k]).map(([k, label, color]) => (
      <span key={k} title={`${label}: ${summary[k]} of ${total}`} className="min-w-1 first:rounded-l-[4px] last:rounded-r-[4px]" style={{ flex: summary[k], background: color }} />))}</div>
    <dl className="flex flex-wrap gap-x-8 gap-y-2">{PARTS.map(([k, label, color]) => (
      <div key={k} className="flex items-baseline gap-2"><span aria-hidden className="size-2.5 rounded-[3px]" style={{ background: color }} /><dt className="text-muted">{label}</dt><dd className="font-semibold tabular-nums">{summary[k]}</dd></div>))}</dl>
  </div>;
}

/** Static export has no dynamic routes, so detail pages read ?id=. */
export function ById({ list, detail }: { list: ReactNode; detail: (id: string) => ReactNode }) {
  const Pick = () => { const id = useSearchParams().get("id"); return <>{id ? detail(id) : list}</>; };
  return <Suspense><Pick /></Suspense>;
}
export function AdminOnly({ children }: { children: ReactNode }) {
  const [admin, session] = [useIsAdmin(), useSession()];
  return admin ? <>{children}</> : <p>This page is for administrators. You are signed in as {session.user_id}.</p>;
}
export { ShortId };
