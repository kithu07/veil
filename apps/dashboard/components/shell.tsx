"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { SessionProvider, signOut, useApi, useSession } from "@/lib/api";

const NAV: Array<{ group: string | null; items: Array<[string, string, boolean?]> }> = [
  { group: null, items: [["/", "Overview"], ["/approvals", "Approvals"], ["/activity", "Activity"], ["/receipts", "Receipts"]] },
  { group: "Control", items: [["/permissions", "Permissions"], ["/policies", "Policies", true], ["/agents", "Agents", true]] },
  { group: "Build", items: [["/playground", "Try a request", true], ["/plugins", "Plugins", true], ["/developer", "Developer"]] },
];

const Mark = () => ( // a permit with its stub
  <svg viewBox="0 0 32 24" width="32" height="24" aria-hidden className="text-carbon"><path fill="currentColor" d="M3 0h16a3 3 0 0 0 6 0h4a3 3 0 0 1 3 3v18a3 3 0 0 1-3 3h-4a3 3 0 0 0-6 0H3a3 3 0 0 1-3-3V3a3 3 0 0 1 3-3Z" />
    <path stroke="var(--desk)" strokeWidth="1.6" strokeDasharray="2.4 2.2" d="M22 5.2v14" /><path fill="none" stroke="var(--desk)" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" d="m6 12.5 3.2 3.2L15 9" /></svg>);

function ThemeSwitch() {
  const [theme, setTheme] = useState("");
  useEffect(() => setTheme(document.documentElement.dataset.theme ?? ""), []);
  const change = (t: string) => {
    setTheme(t);
    if (t) { document.documentElement.dataset.theme = t; localStorage.setItem("theme", t); } else { delete document.documentElement.dataset.theme; localStorage.removeItem("theme"); }
  };
  return <label className="flex items-center gap-2 text-sm text-muted">Theme<select className="field min-h-9! w-auto! py-1!" value={theme} onChange={(e) => change(e.target.value)}><option value="">System</option><option value="light">Light</option><option value="dark">Dark</option></select></label>;
}

function SignIn({ submit, problem }: { submit: (token: string) => Promise<void>; problem: string | null }) {
  const [error, setError] = useState(problem);
  const send = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    try { await submit(String(new FormData(e.currentTarget).get("token")).trim()); } catch (x) { setError((x as Error).message); }
  };
  return (
    <main className="mx-auto grid min-h-dvh max-w-md content-center gap-6 p-6">
      <Mark /><h1>Sign in to your governance server</h1>
      <p className="text-muted">Open the link that <code>governance-os serve</code> printed, or create a token with <code>governance-os token admin</code> and paste it here.</p>
      <form onSubmit={send} className="grid gap-3">
        <label className="grid gap-1 font-semibold">Access token<input name="token" type="password" required autoComplete="off" className="field font-mono font-normal" /></label>
        <button className="btn btn-main">Sign in</button>
        {error ? <p role="alert" className="text-bad">{error}</p> : null}
      </form>
    </main>);
}

function Frame({ children }: { children: ReactNode }) {
  const path = usePathname().replace(/(.)\/$/, "$1");
  const session = useSession();
  const { data } = useApi<{ pending: number }>("/overview");
  return (
    <div className="min-h-dvh lg:grid lg:grid-cols-[15rem_1fr]">
      <a href="#main" className="btn btn-main sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-10">Skip to content</a>
      <aside className="flex flex-col gap-4 border-line p-4 max-lg:border-b lg:sticky lg:top-0 lg:h-dvh lg:overflow-y-auto lg:border-r lg:p-5">
        <Link href="/" className="flex items-center gap-2.5 font-bold"><Mark />Governance OS</Link>
        <nav aria-label="Main" className="relative flex gap-1 max-lg:-mx-4 max-lg:overflow-x-auto max-lg:px-4 max-lg:py-1.5 lg:mt-3 lg:flex-col lg:gap-5">
          {NAV.map(({ group, items }) => <div key={group ?? "main"} className="flex gap-1 lg:flex-col">
            {group ? <p className="px-2.5 pb-0.5 text-sm text-muted max-lg:sr-only">{group}</p> : null}
            {items.filter(([, , admin]) => !admin || session.role === "admin").map(([href, label]) => (
              <Link key={href} href={href} aria-current={path === href ? "page" : undefined}
                className="flex min-h-9 items-center justify-between gap-2 rounded-[7px] px-2.5 font-medium whitespace-nowrap hover:bg-paper aria-[current=page]:bg-paper aria-[current=page]:text-carbon aria-[current=page]:shadow-[0_0_0_1px_var(--line)]">
                {label}{href === "/approvals" && data?.pending ? <span className="rounded-full bg-carbon px-2 text-sm font-semibold text-on-carbon">{data.pending}<span className="sr-only"> waiting</span></span> : null}</Link>))}
          </div>)}
        </nav>
        <div className="flex flex-wrap items-center justify-between gap-3 text-sm lg:mt-auto lg:flex-col lg:items-stretch">
          <ThemeSwitch />
          <div className="flex items-center justify-between gap-3"><span className="text-muted">{session.role === "admin" ? "Administrator" : session.user_id}</span><button className="link" onClick={() => void signOut()}>Sign out</button></div>
        </div>
      </aside>
      <main id="main" className="min-w-0 px-4 py-8 sm:px-8 lg:px-12 lg:py-10"><div className="mx-auto max-w-5xl">{children}</div></main>
    </div>);
}
export const Shell = ({ children }: { children: ReactNode }) => <SessionProvider signIn={(submit, problem) => <SignIn submit={submit} problem={problem} />}><Frame>{children}</Frame></SessionProvider>;
