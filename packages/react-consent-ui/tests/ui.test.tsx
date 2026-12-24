// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { renderToString } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ActiveConsent, ConsentPrompt, createConsentClient, createConsentController, scopeOptions, useConsentPrompt, type ConsentPromptOptions, type ConsentRequest } from "../src/index.js";

const request = (over: Partial<ConsentRequest> = {}): ConsentRequest => ({
  id: "apr_1", agent_id: "helper", agent_name: "Mail helper", session_id: "s", action: "email.send", resource: "email:bo@example.com", args_preview: { subject: "Hello" },
  purpose: "Reply to Bo", purpose_source: "agent", consequence: "An email is sent", reversible: false, data_shared: ["Your address"], risk: "HIGH", expires_at: new Date(Date.now() + 60_000).toISOString(), ...over });
afterEach(() => { cleanup(); vi.useRealTimers(); });
const setup = (over: Partial<ConsentRequest> = {}, props: object = {}) => {
  const [onApprove, onDeny] = [vi.fn(), vi.fn()];
  const view = render(<ConsentPrompt request={request(over)} onApprove={onApprove} onDeny={onDeny} {...props} />);
  return { onApprove, onDeny, ...view };
};
const click = async (name: string | RegExp) => act(async () => { fireEvent.click(screen.getByRole("button", { name })); });

describe("ConsentPrompt", () => {
  it("shows what a person needs to decide", () => {
    setup();
    const region = screen.getByRole("region", { name: "Mail helper is asking for permission" });
    for (const text of ["email.send", "email:bo@example.com", "Reply to Bo", "the agent's own explanation", "An email is sent", "Your address", "High risk"]) expect(region.textContent).toContain(text);
    expect(document.activeElement).toBe(document.body); // nothing is pre-focused, so Enter cannot approve by accident
  });
  it("says so when a fact was not provided", () => {
    setup({ consequence: null, reversible: null, data_shared: null, purpose: null });
    expect(screen.getAllByText("Not stated")).toHaveLength(4);
  });
  it("approves once by default, and only once", async () => {
    const { onApprove } = setup();
    await click("Approve once");
    expect(onApprove).toHaveBeenCalledExactlyOnceWith({ approved: true, scope: "once" }, expect.objectContaining({ id: "apr_1" }));
    expect(screen.getByRole("status").textContent).toBe("Approved");
    expect(screen.queryByRole("button")).toBeNull();
  });
  it("offers a session and a limited time", async () => {
    const { onApprove } = setup();
    fireEvent.click(screen.getByLabelText("For 15 minutes"));
    await click("Approve for 15 minutes");
    expect(onApprove.mock.calls[0]![0]).toEqual({ approved: true, scope: "duration", duration_seconds: 900 });
  });
  it("denies", async () => {
    const { onDeny } = setup();
    await click("Deny");
    expect(onDeny.mock.calls[0]![0]).toEqual({ approved: false });
  });
  it("does not claim success when saving fails, and allows a retry", async () => {
    const onApprove = vi.fn().mockRejectedValueOnce(new Error("offline")).mockResolvedValueOnce(null);
    setup({}, { onApprove });
    await click("Approve once");
    expect(screen.getByRole("status").textContent).toMatch(/not saved.*offline/);
    await click("Approve once");
    expect(screen.getByRole("status").textContent).toBe("Approved");
  });
  it("closes when the request expires", async () => {
    vi.useFakeTimers();
    setup({ expires_at: new Date(Date.now() + 3000).toISOString() });
    await act(async () => { vi.advanceTimersByTime(4000); });
    expect(screen.queryByRole("button")).toBeNull();
    expect(screen.getByRole("status").textContent).toMatch(/expired/);
  });
  it("resets a broad choice when the next request arrives", () => {
    const { rerender } = setup();
    fireEvent.click(screen.getByLabelText("This session"));
    rerender(<ConsentPrompt request={request({ id: "apr_2" })} onApprove={vi.fn()} onDeny={vi.fn()} />);
    expect(screen.getByRole("button", { name: "Approve once" })).toBeTruthy();
  });
  it("treats request text as text, and supports translation, branding and unstyled use", () => {
    const { container } = setup({ purpose: "<img src=x onerror=alert(1)>" }, { unstyled: true, brand: "Acme", strings: { deny: "Ablehnen" } });
    expect(container.querySelector("img")).toBeNull();
    expect(container.innerHTML).not.toContain("gos-");
    expect(screen.getByRole("button", { name: "Ablehnen" })).toBeTruthy();
    expect(screen.getByText("Acme")).toBeTruthy();
  });
  it("renders on a server", () => { expect(renderToString(<ConsentPrompt request={request()} onApprove={() => {}} onDeny={() => {}} />)).toContain("Mail helper"); });
});

describe("headless", () => {
  it("never offers broad consent for critical actions or absent sessions", () => {
    expect(scopeOptions(request({ risk: "CRITICAL" })).map((o) => o.scope)).toEqual(["once"]);
    expect(scopeOptions(request({ session_id: null })).map((o) => o.scope)).toEqual(["once", "duration"]);
  });
  it("works without React and ignores a second answer", async () => {
    const [onApprove, onDeny] = [vi.fn(), vi.fn()];
    const c = createConsentController({ request: request(), onApprove, onDeny });
    await Promise.all([c.deny(), c.approve()]);
    expect([onDeny.mock.calls.length, onApprove.mock.calls.length, c.getState().status]).toEqual([1, 0, "denied"]);
    const late = createConsentController({ request: request({ expires_at: "2020-01-01T00:00:00Z" }), onApprove, onDeny });
    await late.approve();
    expect(onApprove).not.toHaveBeenCalled();
  });
  it("drives custom markup through the hook", async () => {
    const onApprove = vi.fn();
    const Mine = (o: ConsentPromptOptions) => { const p = useConsentPrompt(o); return <button onClick={() => p.approve()}>{p.status}</button>; };
    render(<Mine request={request()} onApprove={onApprove} onDeny={vi.fn()} />);
    await click("waiting");
    expect(screen.getByRole("button").textContent).toBe("approved");
  });
  it("client sends a bearer token, no cookies, and surfaces server errors", async () => {
    const fetch = vi.fn(async (url: string, init: RequestInit) => init.method === "POST" ? new Response(JSON.stringify({ message: "already denied" }), { status: 409 }) : new Response("[]"));
    const client = createConsentClient({ baseUrl: "http://x/", token: "t", fetch: fetch as any });
    await client.pending();
    expect(fetch).toHaveBeenCalledWith("http://x/v1/requests?status=pending", expect.objectContaining({ credentials: "omit", headers: { Authorization: "Bearer t" } }));
    await expect(client.resolve("a/b", { approved: true })).rejects.toThrow("already denied");
    expect(fetch.mock.calls[1]![0]).toContain("a%2Fb");
  });
});

it("ActiveConsent revokes", async () => {
  const onRevoke = vi.fn();
  render(<ActiveConsent grant={{ id: "g", agent_id: "a", action: "x", resource_scope: "y", kind: "persistent" }} onRevoke={onRevoke} />);
  await click("Revoke");
  await waitFor(() => expect(screen.getByRole("status").textContent).toBe("Revoked"));
});
