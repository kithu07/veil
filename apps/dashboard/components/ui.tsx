"use client";
import Link from "next/link";
import { useState, type ReactNode } from "react";

type Tone = "ok" | "wait" | "bad" | "plain";
const TONE: Record<Tone, string> = { ok: "text-ok", wait: "text-wait", bad: "text-bad", plain: "text-muted" };
const ICON: Record<Tone, ReactNode> = {
  ok: <path d="M3 8.5 6.5 12 13 4.5" />, wait: <><circle cx="8" cy="8" r="6" /><path d="M8 4.8V8l2 1.6" /></>, bad: <path d="m4 4 8 8m0-8-8 8" />, plain: <path d="M3.5 8h9" /> };
const STATUS: Record<string, [Tone, string]> = {
  completed: ["ok", "Completed"], running: ["wait", "Running"], failed: ["bad", "Failed"], blocked: ["bad", "Blocked"], partial: ["wait", "Finished without a receipt"],
  executed: ["ok", "Done"], unknown: ["wait", "Outcome unknown"], pending: ["wait", "Waiting"], approved: ["ok", "Approved"], denied: ["bad", "Denied"], expired: ["plain", "Expired"], cancelled: ["plain", "Cancelled"],
  active: ["ok", "Active"], consumed: ["plain", "Used"], revoked: ["bad", "Revoked"], ALLOW: ["ok", "Allowed"], ASK: ["wait", "Needs approval"], DENY: ["bad", "Denied"], INDETERMINATE: ["bad", "Blocked: could not decide"],
  allow: ["ok", "Allow"], ask: ["wait", "Ask"], deny: ["bad", "Deny"],
  SUPPORTED: ["ok", "Supported"], PARTIALLY_SUPPORTED: ["wait", "Partly supported"], CONTRADICTED: ["bad", "Contradicted"], INSUFFICIENT_EVIDENCE: ["plain", "No evidence found"], UNVERIFIABLE: ["plain", "Not checkable"], NOT_CHECKED: ["plain", "Not checked"],
};
export function Status({ value }: { value: string }) {
  const [tone, label] = STATUS[value] ?? ["plain", value];
  return <span className={`inline-flex items-center gap-1.5 font-semibold whitespace-nowrap ${TONE[tone]}`}>
    <svg viewBox="0 0 16 16" width="15" height="15" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden>{ICON[tone]}</svg>{label}</span>;
}

export const Page = ({ title, intro, actions, children }: { title: ReactNode; intro?: ReactNode; actions?: ReactNode; children: ReactNode }) => (
  <div className="flex flex-col gap-8">
    <header className="flex flex-wrap items-end justify-between gap-4">
      <div className="max-w-2xl"><h1>{title}</h1>{intro ? <p className="mt-2 text-muted">{intro}</p> : null}</div>{actions}
    </header>
    {children}
  </div>);
export const Section = ({ title, aside, children }: { title: string; aside?: ReactNode; children: ReactNode }) => (
  <section className="flex flex-col gap-3"><div className="flex flex-wrap items-baseline justify-between gap-2"><h2>{title}</h2>{aside}</div>{children}</section>);
export const Notice = ({ tone = "plain", children }: { tone?: Tone; children: ReactNode }) => (
  <div role={tone === "bad" ? "alert" : undefined} className={`sheet px-4 py-3 ${tone === "bad" ? "text-bad" : tone === "wait" ? "text-wait" : ""}`}>{children}</div>);
export const Empty = ({ title, children }: { title: string; children?: ReactNode }) => (
  <div className="sheet px-6 py-8"><p className="font-semibold">{title}</p>{children ? <div className="mt-1 max-w-xl text-muted">{children}</div> : null}</div>);

/** Loading, failure and empty states in one place, so no page can show a zero it did not receive. */
export function Loaded<T>({ from, children, empty }: { from: { data: T | undefined; error: string | null }; children: (data: T) => ReactNode; empty?: ReactNode }) {
  if (from.data === undefined) return from.error ? <Notice tone="bad">{from.error}</Notice> : <div className="sheet h-24 animate-pulse" aria-label="Loading" role="status" />;
  return <>{from.error ? <Notice tone="wait">Showing the last data received. {from.error}</Notice> : null}{empty && Array.isArray(from.data) && !from.data.length ? empty : children(from.data)}</>;
}

export function Table({ head, rows, label }: { head: string[]; rows: Array<{ key: string; cells: ReactNode[] }>; label: string }) {
  return (
    <div className="sheet overflow-x-auto" tabIndex={0} role="region" aria-label={label}>
      <table className="w-full max-lg:min-w-3xl text-left">
        <thead><tr>{head.map((h) => <th key={h} scope="col" className="px-4 py-2.5 text-sm font-medium whitespace-nowrap text-muted">{h}</th>)}</tr></thead>
        <tbody>{rows.map((r) => <tr key={r.key} className="border-t border-line hover:bg-stub">{r.cells.map((c, i) => <td key={i} className="px-4 py-2.5 align-top">{c}</td>)}</tr>)}</tbody>
      </table>
    </div>);
}
export const Facts = ({ items }: { items: Array<[string, ReactNode]> }) => (
  <dl className="grid gap-x-8 gap-y-3 sm:grid-cols-2 lg:grid-cols-3">{items.map(([k, v]) => <div key={k} className="min-w-0"><dt className="text-sm text-muted">{k}</dt><dd className="wrap-anywhere">{v}</dd></div>)}</dl>);

const relative = new Intl.RelativeTimeFormat("en", { numeric: "auto" });
export function When({ at }: { at: string | null | undefined }) {
  if (!at) return <span className="text-muted">Never</span>;
  const s = (Date.parse(at) - Date.now()) / 1000;
  const [n, unit]: [number, Intl.RelativeTimeFormatUnit] = Math.abs(s) < 60 ? [s, "second"] : Math.abs(s) < 3600 ? [s / 60, "minute"] : Math.abs(s) < 86400 ? [s / 3600, "hour"] : [s / 86400, "day"];
  return <time dateTime={at} title={new Date(at).toLocaleString()} className="whitespace-nowrap">{Math.abs(s) < 5 ? "just now" : relative.format(Math.round(n), unit)}</time>;
}
export const ShortId = ({ id }: { id: string }) => <code title={id}>{id.replace(/^([a-z]+_.{8}).*$/, "$1")}</code>;
export const To = ({ href, children }: { href: string; children: ReactNode }) => <Link href={href} className="link">{children}</Link>;

export function Copy({ text }: { text: string }) {
  const [state, set] = useState("Copy");
  return <button type="button" className="btn" onClick={() => navigator.clipboard.writeText(text).then(() => set("Copied"), () => set("Copy failed"))} onBlur={() => set("Copy")}>{state}</button>;
}
export const Code = ({ text, label }: { text: string; label?: string }) => (
  <figure className="sheet overflow-hidden"><figcaption className="flex items-center justify-between gap-4 bg-stub px-4 py-1.5 text-sm text-muted"><span>{label}</span><Copy text={text} /></figcaption>
    <pre tabIndex={0} className="overflow-x-auto p-4">{text}</pre></figure>);

/** Runs a change, reports failure next to the control, and never assumes it worked. */
export function Act({ children, run, className = "btn", confirm }: { children: ReactNode; run: () => Promise<unknown>; className?: string; confirm?: string }) {
  const [state, set] = useState<{ busy: boolean; armed: boolean; error: string | null }>({ busy: false, armed: false, error: null });
  const go = async () => {
    if (confirm && !state.armed) return set({ ...state, armed: true });
    set({ busy: true, armed: false, error: null });
    try { await run(); set({ busy: false, armed: false, error: null }); } catch (e) { set({ busy: false, armed: false, error: (e as Error).message }); }
  };
  return <span className="inline-flex flex-wrap items-center gap-2">
    <button type="button" className={className} disabled={state.busy} onClick={go} onBlur={() => state.armed && set({ ...state, armed: false })}>{state.armed ? confirm : children}</button>
    {state.error ? <span role="alert" className="text-sm text-bad">{state.error}</span> : null}</span>;
}
