# Approval interface

A request can be answered from your own code (`approval_handler`), the dashboard, the command line, or a prompt embedded in your product.

## React

<!-- not run: needs a browser bundler; the package's own tests render this component -->
```js
import { ConsentPrompt, createConsentClient } from "@governance-os/react-consent-ui";
import "@governance-os/react-consent-ui/styles.css";
import { useEffect, useMemo, useState } from "react";

export function Approvals({ token }) {
  const client = useMemo(() => createConsentClient({ baseUrl: "http://127.0.0.1:8787", token }), [token]);
  const [requests, setRequests] = useState([]);
  useEffect(() => client.watch(setRequests), [client]);
  return requests.map((r) => (
    <ConsentPrompt key={r.id} request={r} brand="Acme"
      onApprove={(answer) => client.resolve(r.id, answer)}
      onDeny={(answer) => client.resolve(r.id, answer)} />
  ));
}
```

`token` must be an **approver** token for the signed-in person, created by your backend:

```bash
governance-os token approver --user ann
```

That person can answer only their own requests. Never send an admin token to a browser, and never give an agent an approver token. If your page is on another origin, start the server with `--allow-origin https://app.example.com`.

If `onApprove` throws, the prompt says the answer was not saved and lets the person try again.

### Make it yours

- **Colours and type:** set `--gos-accent`, `--gos-paper`, `--gos-ink`, `--gos-radius` and the other `--gos-*` properties, in CSS or with `style`.
- **Classes:** `classNames={{ approve: "my-button" }}`, or `unstyled` to start from nothing.
- **Language:** `strings={{ deny: "Ablehnen", ... }}`. Start from the exported `defaultStrings`.
- **Durations:** `durations={[300, 3600]}`.
- **Your own markup:** `useConsentPrompt(...)` gives the state and actions without any HTML.
- **Taking permission back:** `<ActiveConsent grant={g} onRevoke={...} />`.

## Without React

`@governance-os/react-consent-ui/headless` has no React or DOM code:

```js
import { createConsentController } from "@governance-os/react-consent-ui/headless";

const request = { id: "apr_1", agent_id: "assistant", action: "email.send", resource: "email:bo@example.com", risk: "HIGH", expires_at: new Date(Date.now() + 60_000).toISOString() };
const prompt = createConsentController({ request, onApprove: async (answer) => console.log("save", answer), onDeny: async () => {} });
const stop = prompt.subscribe(() => console.log(prompt.getState().status));
await prompt.approve({ id: "once", scope: "once" });
stop();
```

## Built-in behaviour

- "Just this once" is preselected, and the choice resets for each request. Critical actions offer nothing broader.
- No button takes focus on its own, so a stray Enter key cannot approve.
- An explanation written by the agent is labelled as the agent's own.
- Closing the window is not an answer. The request keeps waiting, then expires, and the action does not run.
- Works with a keyboard and screen readers, follows light and dark mode, and supports forced colours. It has not had an independent accessibility audit.
