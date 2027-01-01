# Extensions

There is no plugin system. An extension is reviewed code in this repository, turned on at build time. It runs inside the login service with all of its privileges, so a TypeScript interface is no sandbox. Uploading code, loading remote modules and generic hooks that could grant access are not wanted.

## Rules for any extension

- It supplies facts or carries a message. It never grants access, picks the person, sets the time of an authentication or decides what evidence is worth. The core does that.
- Its output is checked at runtime. Missing, late, stale or malformed output never gives access, and nothing falls back to something weaker.
- It gets only the connections and secrets it needs, with a timeout.
- Accounts are never linked by email address.
- It comes with tests for success, timeout, malformed data and being turned off. Turning it off invalidates evidence that rests on it.

## Sign-in methods

`METHODS` in `authentication.ts` lists every way to sign in, with its `acr` and `amr`. A new method needs:

1. an entry there,
2. a verifier that writes an authentication event, as in `passkeys.ts` and `passwords.ts`,
3. a migration that lets the database store its event and credential,
4. a row in `web/methods.ts` and an action in `web/client.ts`. The compiler reports a missing one.

Evidence of a method that a build does not know, or with another `ASSURANCE_VERSION`, counts for nothing. The person signs in again. Existing applications do not accept a new method until their catalog entry [lists it](administration/branding.md#sign-in-methods).

## Signal sources

A `SignalSource` in `signals.ts` gives policies one more fact. Register it in the list in `sources.ts`, which is empty now.

```ts
const country: SignalSource = {
  name: "country",
  provider: "The address the edge saw at sign-in",
  maxAgeSeconds: 8 * 60 * 60,
  attributes: {
    code: { type: "text", name: "Country", values: { SE: "Sweden" }, unknown: ["XX"] },
    network: { type: "text", optional: true },
  },
  read: async ({ principalId, sessionId, clientId, now }) =>
    ({ observedAt, facts: { code: "SE" } }),
};
```

- Names are unique, and `now`, `local` and `signIn` are taken. The service does not start with an incomplete declaration.
- `provider` says who is the authority for the facts. It is for people who review a policy.
- `name` and `hint` are what people see, and `values` names the values that are known beforehand. `unknown` lists the values that say nothing, such as a code for an unknown country. Without it, "is not Sweden" would be true for them. All four are optional.
- The types are `text`, `number`, `boolean` and `texts`. An answer has at most 4096 characters as JSON.
- `observedAt` is when the fact was seen, not when it was asked for. Older than `maxAgeSeconds` counts as missing.
- When a fact is missing, undeclared, of another type or too old, the whole answer is left out, and rules that [say what is allowed](AUTHORIZATION.md#policies) deny. This cannot be configured, and there are no default values, because one could let people in.
- Answer from facts the service verified itself, never from what a browser or an application claims. Answer null when nothing is known.
- An application's backend asks on a person's behalf, so its address says nothing about the person's country. Record a country at sign-in, from a header that only the trusted proxy can set.
- [How policies weigh signals](AUTHORIZATION.md#signals) also covers timeouts and what is logged.

## Issuer and policy service

`Issuer` and `SessionEnder` in `issuer.ts` are all that IAM knows about Hydra. `PolicyEvaluator` in `policy.ts` is all it knows about Cerbos. Provider-specific payloads stay behind them. Replacing one changes a trust boundary, so propose it first and repeat the [measured behavior](OIDC.md#observed-hydra-behavior).

## Not built yet

- Any signal source, such as country or device posture.
- Sign-in through another identity provider.
- Claims made for one application.
- Sign-out sent to anything but the issuer.
