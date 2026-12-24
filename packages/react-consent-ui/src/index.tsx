"use client";
import { useEffect, useId, useMemo, useRef, useState, useSyncExternalStore, type CSSProperties, type ReactNode } from "react";
import { createConsentController, defaultStrings, scopeOptions, type ConsentAnswer, type ConsentGrantView, type ConsentRequest, type ConsentState, type ConsentStrings, type ScopeOption } from "./headless.js";

export * from "./headless.js";

export interface ConsentPromptOptions {
  request: ConsentRequest;
  onApprove: (answer: ConsentAnswer, request: ConsentRequest) => unknown;
  onDeny: (answer: ConsentAnswer, request: ConsentRequest) => unknown;
  /** Durations offered, in seconds. Default: 15 minutes. */
  durations?: number[];
}
export interface ConsentPromptState extends ConsentState {
  options: ScopeOption[];
  selected: ScopeOption;
  select(option: ScopeOption): void;
  approve(): Promise<void>;
  deny(reason?: string): Promise<void>;
  busy: boolean;
  settled: boolean;
}

/** Headless: all the behaviour, none of the markup. */
export function useConsentPrompt({ request, onApprove, onDeny, durations }: ConsentPromptOptions): ConsentPromptState {
  const handlers = useRef({ onApprove, onDeny });
  useEffect(() => { handlers.current = { onApprove, onDeny }; });
  const controller = useMemo(() => createConsentController({
    request, onApprove: (a, r) => handlers.current.onApprove(a, r), onDeny: (a, r) => handlers.current.onDeny(a, r),
  }), [request.id, request.expires_at]); // eslint-disable-line react-hooks/exhaustive-deps
  const state = useSyncExternalStore(controller.subscribe, controller.getState, controller.getState);
  const options = scopeOptions(request, durations);
  const [choice, setChoice] = useState("once");
  useEffect(() => setChoice("once"), [request.id]); // a broad choice never carries over to the next request
  const selected = options.find((o) => o.id === choice) ?? options[0]!;
  return { ...state, options, selected, select: (o) => setChoice(o.id), approve: () => controller.approve(selected), deny: controller.deny,
    busy: state.status === "sending", settled: ["approved", "denied", "expired"].includes(state.status) };
}

type Slot = "root" | "body" | "stub" | "title" | "details" | "scopes" | "actions" | "approve" | "deny" | "status";
export interface ConsentPromptProps extends ConsentPromptOptions {
  /** Your product's name or logo. */
  brand?: ReactNode;
  strings?: Partial<ConsentStrings>;
  className?: string;
  classNames?: Partial<Record<Slot, string>>;
  /** Drop the built-in class names and style it entirely yourself. */
  unstyled?: boolean;
  /** CSS custom properties, for example { "--gos-accent": "#0a7" }. */
  style?: CSSProperties & Record<`--gos-${string}`, string>;
  headingLevel?: 1 | 2 | 3 | 4;
  /** Extra content above the buttons. */
  children?: ReactNode;
}

export function ConsentPrompt({ brand, strings, className, classNames = {}, unstyled, style, headingLevel = 2, children, ...options }: ConsentPromptProps): ReactNode {
  const { request } = options;
  const t: ConsentStrings = { ...defaultStrings, ...strings };
  const p = useConsentPrompt(options);
  const id = useId();
  const cls = (slot: Slot) => [unstyled ? "" : `gos-${slot}`, classNames[slot], slot === "root" ? className : ""].filter(Boolean).join(" ") || undefined;
  const Heading = `h${headingLevel}` as "h2";
  const agent = request.agent_name || request.agent_id;
  const preview = request.args_preview === null || request.args_preview === undefined ? null
    : typeof request.args_preview === "string" ? request.args_preview : JSON.stringify(request.args_preview, null, 2);
  const row = (label: string, value: ReactNode, note?: ReactNode) => <div><dt>{label}</dt><dd>{value}{note ? <small>{note}</small> : null}</dd></div>;
  const message = p.status === "sending" ? t.sending : p.status === "approved" ? t.approved : p.status === "denied" ? t.denied : p.status === "expired" ? t.expired
    : p.status === "failed" ? `${t.failed}${p.error ? ` (${p.error})` : ""}` : "";
  return (
    <section className={cls("root")} style={style} aria-labelledby={`${id}-title`} data-status={p.status} data-risk={request.risk}>
      <div className={cls("body")}>
        {brand ? <div data-brand="">{brand}</div> : null}
        <Heading id={`${id}-title`} className={cls("title")}>{t.title(agent)}</Heading>
        <dl className={cls("details")}>
          {row(t.action, <code>{request.action}</code>, <span data-risk-label="">{t.risk(request.risk)}</span>)}
          {row(t.resource, <code>{request.resource}</code>)}
          {row(t.purpose, request.purpose || t.notStated, request.purpose && request.purpose_source !== "developer" ? t.statedByAgent : null)}
          {row(t.consequence, request.consequence || t.notStated)}
          {row(t.reversible, request.reversible === true ? t.yes : request.reversible === false ? t.no : t.notStated)}
          {row(t.shares, request.data_shared ? request.data_shared.join(", ") || t.nothingShared : t.notStated)}
        </dl>
        {preview ? <details><summary>{t.details}</summary><pre tabIndex={0}>{preview}</pre></details> : null}
      </div>
      <div className={cls("stub")}>
        {!p.settled ? <>
          {p.options.length > 1 ? (
            <fieldset className={cls("scopes")} disabled={p.busy} aria-describedby={`${id}-help`}>
              <legend>{t.scopeLegend}</legend>
              {p.options.map((o) => <label key={o.id}><input type="radio" name={`${id}-scope`} checked={o.id === p.selected.id} onChange={() => p.select(o)} />{t.scope(o)}</label>)}
            </fieldset>
          ) : null}
          <p id={`${id}-help`} data-help="">{t.scopeHelp(p.selected)}</p>
          {children}
          <div className={cls("actions")}>
            <button type="button" className={cls("deny")} disabled={p.busy} onClick={() => void p.deny()}>{t.deny}</button>
            <button type="button" className={cls("approve")} disabled={p.busy} onClick={() => void p.approve()}>{t.approve(p.selected)}</button>
          </div>
          <p data-expiry="">{t.expiresIn(p.remainingMs)}</p>
        </> : null}
        <p role="status" className={cls("status")}>{message}</p>
      </div>
    </section>
  );
}

/** Shows a permission that is still active, with a way to take it back. */
export function ActiveConsent({ grant, agentName, onRevoke, strings, className }: {
  grant: ConsentGrantView; agentName?: string; onRevoke: (grant: ConsentGrantView) => unknown; strings?: Partial<ConsentStrings>; className?: string;
}): ReactNode {
  const t: ConsentStrings = { ...defaultStrings, ...strings };
  const [state, setState] = useState<"idle" | "busy" | "done" | string>("idle");
  const revoke = async () => {
    setState("busy");
    try { await onRevoke(grant); setState("done"); } catch (e) { setState(`${t.failed} (${e instanceof Error ? e.message : String(e)})`); }
  };
  return (
    <div className={["gos-grant", className].filter(Boolean).join(" ")}>
      <div>
        <strong>{t.grantTitle(agentName ?? grant.agent_id, grant.action)}</strong> <code>{grant.resource_scope}</code>
        <small>{grant.expires_at ? t.until(new Date(grant.expires_at).toLocaleString()) : grant.kind === "session" ? t.untilSessionEnds : t.untilRevoked}</small>
      </div>
      {state === "done" ? null : <button type="button" className="gos-deny" disabled={state === "busy"} onClick={() => void revoke()}>{t.revoke}</button>}
      <span role="status">{state === "done" ? t.revoked : state === "idle" || state === "busy" ? "" : state}</span>
    </div>
  );
}
