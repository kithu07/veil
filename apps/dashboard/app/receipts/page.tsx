"use client";
import { ById, ClaimBar, type Summary } from "@/components/shared";
import { Empty, Facts, Loaded, Notice, Page, Section, Status, Table, To, When } from "@/components/ui";
import { useApi } from "@/lib/api";

function List() {
  const rows = useApi<any[]>("/receipts?limit=200");
  return <Page title="Receipts" intro="What an agent said, and what it had actually retrieved to back it up.">
    <Loaded from={rows} empty={<Empty title="No receipts yet">A receipt is made each time an agent finishes with the proof module on.</Empty>}>{(r) => (
      <Table label="Receipts" head={["Agent", "Created", "Supported", "Contradicted", "Not verified", "Sources", "Link problems", ""]} rows={r.map((x) => { const s: Summary = x.summary; return { key: x.receipt_id, cells: [
        <span key="a" className="font-semibold">{x.agent_id}</span>, <When key="w" at={x.generated_at} />, `${s.supported} of ${s.total_claims}`, s.contradicted ? <span key="c" className="font-semibold text-bad">{s.contradicted}</span> : 0, s.unverified, x.sources, x.citation_issues, <To key="o" href={`/receipts?id=${x.receipt_id}`}>Open</To>] }; })} />)}</Loaded></Page>;
}

const QUALITY: Record<string, string> = { full_source: "Full source", snippet: "Search snippet only", asserted: "Supplied by the application", none: "None" };
function Detail({ id }: { id: string }) {
  const found = useApi<{ receipt: any; verification: { hash_valid: boolean; signed: boolean; signature_valid: boolean | null } }>(`/receipts/${id}`, 0);
  return <Page title="Evidence receipt" intro={<To href="/receipts">All receipts</To>} actions={<a className="btn" href={`/v1/receipts/${id}/text`} target="_blank" rel="noreferrer">Plain text</a>}>
    <Loaded from={found}>{({ receipt: r, verification: v }) => {
      const source = new Map<string, any>(r.sources.map((s: any, i: number) => [s.id, { ...s, n: i + 1 }]));
      const broken = !v.hash_valid || v.signature_valid === false;
      return <>
        {broken ? <Notice tone="bad"><strong>This receipt was changed after it was created.</strong> Do not rely on it.</Notice> : null}
        <article className="sheet">
          <div className="grid gap-6 p-6">
            <Facts items={[["Agent", r.agent_id], ["Created", new Date(r.generated_at).toLocaleString()], ["Run", <To key="r" href={`/activity?id=${r.execution_id}`}>Open timeline</To>]]} />
            {r.summary.total_claims ? <ClaimBar summary={r.summary} /> : <p>No statements to check were found in the output.</p>}
          </div>
          {r.claims.length ? <ol className="perforated divide-y divide-line">{r.claims.map((c: any) => (
            <li key={c.claim_id} className="grid gap-x-8 gap-y-3 px-6 py-5 md:grid-cols-[1fr_minmax(0,1.1fr)]">
              <div><p className="font-semibold">{c.text}</p><p className="mt-1"><Status value={c.status} /></p></div>
              <div className="grid content-start gap-3 text-[.9375rem]">
                {[...c.supporting.map((e: any) => ["Says", e]), ...c.contradicting.map((e: any) => ["Disagrees", e])].map(([word, e]: any, i) => { const s = source.get(e.evidence_id); return (
                  <blockquote key={i} className={`border-l-2 pl-3 ${word === "Says" ? "border-ok" : "border-bad"}`}><p>“{e.text}”</p><footer className="text-sm text-muted">{s ? <>{s.title ?? s.source_id} (source {s.n})</> : "Unknown source"} · {word === "Says" ? "matches" : "disagrees"}</footer></blockquote>); })}
                <p className="text-muted">{c.explanation[0]?.toUpperCase() + c.explanation.slice(1)}. {c.assessment.evidence_quality !== "none" ? `${QUALITY[c.assessment.evidence_quality]}, ${c.assessment.method_strength} text match.` : ""}</p>
                {c.limitations.map((l: string) => <p key={l} className="text-wait">{l[0]!.toUpperCase() + l.slice(1)}.</p>)}
              </div>
            </li>))}</ol> : null}
          <footer className="perforated grid gap-2 rounded-b-[10px] bg-stub p-6 text-sm">
            <p className="font-semibold">{broken ? "Integrity check failed" : v.signature_valid ? "Unchanged since it was signed on this server" : "Unchanged since it was created (not signed)"}</p>
            <p className="text-muted">This shows the receipt was not edited. It does not show that the sources, or the statements, are true.</p>
            <code className="wrap-anywhere text-muted">{r.integrity.algorithm} {r.integrity.receipt_hash}{r.integrity.key_id ? ` · key ${r.integrity.key_id}` : ""}</code>
          </footer>
        </article>
        <Section title="Sources retrieved">{r.sources.length ? <Table label="Sources" head={["", "Source", "How much was read", "Captured by", "Retrieved"]} rows={r.sources.map((s: any, i: number) => ({ key: s.id, cells: [i + 1, <><span className="font-semibold">{s.title ?? s.source_id}</span><small className="block wrap-anywhere text-muted">{s.source_url ?? s.source_id}</small></>, s.completeness === "full" ? "Full text" : s.completeness === "snippet" ? "Snippet" : "Part", s.captured_by === "runtime" ? `Observed from ${s.retrieval_method}` : s.captured_by === "agent" ? "Agent (cannot support claims)" : s.captured_by, <When key="w" at={s.retrieved_at} />] }))} /> : <Empty title="This run retrieved nothing" />}</Section>
        {r.citations.length ? <Section title="Links in the output"><Table label="Citations" head={["Link", "Retrieved in this run", "Opened to check", "Problem"]} rows={r.citations.map((c: any) => ({ key: c.url, cells: [<span key="u" className="wrap-anywhere">{c.url}</span>, c.retrieved_in_execution ? "Yes" : "No", c.network_checked ? (c.accessible ? "Works" : "Failed") : "Not checked", c.issue ? <span key="i" className="text-bad">{c.issue}</span> : "None found"] }))} /></Section> : null}
        {r.actions.length ? <Section title="Actions taken"><Table label="Actions" head={["Result", "Action", "On", "When"]} rows={r.actions.map((a: any) => ({ key: a.event_id, cells: [<Status key="s" value={a.outcome} />, <code key="a">{a.action}</code>, <code key="r" className="wrap-anywhere">{a.resource}</code>, <When key="w" at={a.at} />] }))} /></Section> : null}
        <Section title="What this receipt cannot tell you"><ul className="sheet list-disc space-y-1 py-4 pr-6 pl-10">{r.limitations.map((l: string) => <li key={l}>{l}</li>)}</ul></Section>
      </>; }}</Loaded></Page>;
}
export default function Receipts() { return <ById list={<List />} detail={(id) => <Detail id={id} />} />; }
