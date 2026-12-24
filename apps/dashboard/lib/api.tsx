"use client";
import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";

export interface Session { csrf: string | null; role: "admin" | "approver"; user_id: string | null }
export class ApiError extends Error { constructor(readonly status: number, message: string) { super(message); } }

let csrf: string | null = null;
export async function api<T = any>(path: string, options: { method?: string; body?: unknown } = {}): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`/v1${path}`, {
      method: options.method ?? (options.body === undefined ? "GET" : "POST"), credentials: "same-origin",
      headers: { ...(options.body === undefined ? {} : { "Content-Type": "application/json" }), ...(csrf ? { "X-CSRF-Token": csrf } : {}) },
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
    });
  } catch { throw new ApiError(0, "The governance server is not reachable. Check that it is still running."); }
  const text = await response.text();
  let data: any = text;
  try { data = JSON.parse(text); } catch { /* plain text */ }
  if (!response.ok) {
    const detail = data?.message ?? (typeof data?.detail === "string" ? data.detail : null);
    if (response.status === 401) window.dispatchEvent(new Event("signed-out"));
    throw new ApiError(response.status, detail ?? `The server answered ${response.status}.`);
  }
  return data as T;
}

const SessionContext = createContext<Session | null>(null);
export const useSession = (): Session => useContext(SessionContext)!;
export const useIsAdmin = (): boolean => useSession().role === "admin";

/** Signs in with the token in the link's fragment, which browsers never send to a server, then removes it from the address bar. */
export function SessionProvider({ children, signIn }: { children: ReactNode; signIn: (submit: (token: string) => Promise<void>, problem: string | null) => ReactNode }) {
  const [session, setSession] = useState<Session | null | undefined>();
  const [problem, setProblem] = useState<string | null>(null);
  const accept = useCallback((s: Session) => { csrf = s.csrf; setProblem(null); setSession(s); }, []);
  const submit = useCallback(async (token: string) => { accept(await api<Session>("/session", { body: { token } })); }, [accept]);
  const started = useRef(false);
  useEffect(() => {
    const out = () => { csrf = null; setSession(null); };
    window.addEventListener("signed-out", out);
    if (!started.current) {
      started.current = true;
      const token = new URLSearchParams(location.hash.slice(1)).get("token");
      if (token) history.replaceState(null, "", location.pathname + location.search);
      (token ? submit(token) : api<Session>("/session").then(accept)).catch((e: ApiError) => { if (token || e.status !== 401) setProblem(e.message); setSession(null); });
    }
    return () => window.removeEventListener("signed-out", out);
  }, [accept, submit]);
  if (session === undefined) return null;
  return session ? <SessionContext value={session}>{children}</SessionContext> : signIn(submit, problem);
}
export async function signOut() { await api("/session", { method: "DELETE" }).catch(() => {}); window.dispatchEvent(new Event("signed-out")); }

/** Loads and keeps refreshing while the tab is visible. Old data stays on screen, marked stale, if a refresh fails. */
export function useApi<T = any>(path: string | null, everyMs = 4000): { data: T | undefined; error: string | null; reload: () => Promise<void> } {
  const [state, setState] = useState<{ path: string | null; data?: T; error: string | null }>({ path, error: null });
  const current = useRef(path);
  current.current = path;
  const reload = useCallback(async () => {
    if (!path) return;
    try { const data = await api<T>(path); if (current.current === path) setState({ path, data, error: null }); }
    catch (e) { if (current.current === path) setState((s) => ({ path, data: s.path === path ? s.data : undefined, error: (e as Error).message })); }
  }, [path]);
  useEffect(() => {
    void reload();
    if (!everyMs) return;
    const timer = setInterval(() => { if (!document.hidden) void reload(); }, everyMs);
    return () => clearInterval(timer);
  }, [reload, everyMs]);
  return { data: state.path === path ? state.data : undefined, error: state.error, reload };
}
