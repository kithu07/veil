"use client";
import { AdminOnly } from "@/components/shared";
import { Act, Empty, Facts, Loaded, Notice, Page } from "@/components/ui";
import { api, useApi } from "@/lib/api";

function Plugins() {
  const plugins = useApi<any[]>("/plugins");
  return <Page title="Plugins" intro="Plugins are registered in your application's code. Here you can see how they are doing and switch them off.">
    <Loaded from={plugins} empty={<Empty title="No plugins are registered">Register one with <code>governance.register_plugin(...)</code>.</Empty>}>{(rows) => <div className="grid gap-4">{rows.map((p) => (
      <article key={p.id} className="sheet grid gap-4 p-6"><div className="flex flex-wrap items-start justify-between gap-3"><div><h2>{p.name}</h2><p className="text-muted">{p.description}</p></div>
        <Act className={p.enabled ? "btn btn-bad" : "btn"} confirm={p.enabled ? "Turn off now?" : undefined} run={async () => { await api(`/plugins/${p.id}/enabled`, { body: { enabled: !p.enabled } }); await plugins.reload(); }}>{p.enabled ? "Turn off" : "Turn on"}</Act></div>
        {p.last_error ? <Notice tone="bad">{p.last_error}</Notice> : null}
        <Facts items={[["State", !p.enabled ? "Turned off" : !p.active ? "Not loaded" : p.last_error ? "Failing" : "Working"], ["Version", p.version], ["Runs", p.isolated ? "In a separate process" : "Inside your application, fully trusted"], ["Granted", p.granted.join(", ") || "Nothing"], ["Used for", p.hooks.join(", ") || "Nothing"]]} /></article>))}</div>}</Loaded></Page>;
}
export default function Guarded() { return <AdminOnly><Plugins /></AdminOnly>; }
