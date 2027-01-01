# Live checks and step-up

An application that only signs people in learns about a change at the next sign-in. With this API it can ask before each action, so that access taken away stops the next request, and it can ask for a new passkey check for one exact change. It takes code in the application's backend. The demo application in [`apps/demo`](../../apps/demo/src/iam.ts) is an example.

## Connect

The address is `https://gatelodge-iam.gatelodge.svc:8447` in the cluster. Name the application's pods in `networkPolicy.applications`, or nothing reaches it. The client certificate is in the Secret `gatelodge-app-NAME-tls`, with the application's `serviceIdentity` as NAME, and [has to be read again](../operations/certificates.md) after a renewal. Guard it like a password: it is the application's identity.

## Requests

A registered application's backend asks IAM directly. It connects with its client certificate on a port and network of its own. The proxy there takes the caller's name from the certificate. All requests are POST with JSON. `session` is the reference from the ID token.

| Request | Body | Answer |
|---|---|---|
| `/internal/v1/session` | `session` | 200 with `authentication` (`time`, `acr`, `amr`), `idleExpiresAt` and `expiresAt`. Extends nothing |
| `/internal/v1/session/activity` | `session` | The same, after extending this application's idle limit |
| `/internal/v1/session/end` | `session` | 200 with an empty object. Other applications stay signed in |
| `/internal/v1/check` | `session`, `action`, `resourceId`, optional `change` | 200 with `id` and `decision`: `allow`, `deny` or `step_up`. `step_up` adds `operation` and `expiresAt` |
| `/internal/v1/operations` | The same fields and `operation` | 200 once, when the confirmed operation is applied. 403 if access or proof is missing, 409 if it is used, expired or not what was confirmed |

- **Act on `allow` and nothing else.** 401 means that the session is not live for this application. 503 means that no trustworthy decision was possible.
- **Report activity only for something a person did**, such as opening a page. IAM cannot tell a person from a timer. An application that reports its own polling defeats its idle limit, though never its absolute limit or anyone else's.
- **Step-up.** `change` holds up to 20 values of at most 500 characters, for the person to confirm. Control characters, broken Unicode, and characters that reorder text or cannot be seen are refused, except the joiners that some languages and emoji need. Send the browser to `/confirm?id=<operation>` on the login host. That page shows IAM's stored copy. Afterwards the browser goes to the client's `confirmed` address with the ID as `operation`. Then call `/operations` with exactly the same values. An operation waits five minutes.
- **Limits.** `checksPerMinute` calls a minute, 50 open at once with 4 worked on at a time, and 20 waiting changes for each sign-in. Beyond any of these the answer is 429.
- **Applying is not deploying.** IAM records the operation once. What the application does afterwards is not part of that transaction.
