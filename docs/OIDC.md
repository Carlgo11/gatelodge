# How sign-in works inside

Hydra is the issuer. IAM is its login and consent application, and decides at every sign-in whether the person may open the application. To connect one, see [what an application must do](integrations/requirements.md).

## Sign-in, step by step

1. Hydra sends the browser to `/login` with a challenge. IAM fetches the request from Hydra's private API and checks it there. Nothing is taken from a form. If the application accepts none of the methods that `acr_values` asks for, the answer is `unmet_authentication_requirements`.
2. If Hydra remembers a login, IAM accepts it only with a live SSO session of the same person in this browser, and only with the evidence recorded for that login. The method and age must fit the application and the request. Otherwise a silent request fails with `login_required`, and any other is sent back with `prompt=login`, which cannot loop.
3. If not, the person signs in. The passkey check is bound to this login request.
4. At consent IAM checks the request, the session, the evidence and [access](AUTHORIZATION.md) again, every time. A requested `max_age` gets 60 seconds of slack there, so that even zero can succeed. Remembered consent only lets Hydra ask silently. Each sign-in gets a new session reference.

The browser is only ever sent on to the issuer's own authorization address. Only registered clients exist, and dynamic registration is off.

Never put the issuer or the login host behind something that needs this issuer to sign in.

## How sessions end

| Event | In IAM, at once | At the issuer, through the worker |
|---|---|---|
| Sign-out, or a session ended from the list | The SSO session and all application sessions under it | The logins of that session |
| Passkey revoked | Every session that rests on it | The logins made with it |
| Suspension, removal, wipe, recovery, or signed out everywhere by an owner | Everything of the person | All logins and consents, which also revokes issued tokens |
| Signing out of one application | That application's session | Nothing. The SSO session goes on |
| The longest time of a sign-in has passed | Nothing more, it has ended by itself | The consents given under it, if they held [a name, an address or roles](integrations/claims.md) |
| Access to one application ended | The next check or sign-in there is denied | Nothing |

The worker tries 10 times over about 36 minutes with growing pauses, then marks the entry as failed. The portal's audit page shows that, and `operator retry-revocations` queues it again. It also ends the sign-ins of removed people who can't be erased because nothing else would end them. Until delivery Hydra may still remember a login. That gives no access, because IAM requires a live session of its own.

Every entry but the end of a single consent is delivered again after 11 minutes, because Hydra stores a login only when the browser returns to it. This relies on `login_consent_request` in Hydra's settings being 10 minutes or less, so do not raise it. Someone who is let back in within that time may be asked to sign in once more.

The development configuration lets tokens last five minutes. Nothing there accepts an access token.

## Observed Hydra behavior

Measured on Hydra v26.2.0 by `bun run test:e2e`, and signing keys by `bun run test:keys`. Repeat them before changing the version.

- Reused SSO keeps the original `auth_time`. `max_age` is judged against it. `max_age=0` and `prompt=login` always reach the login application as a new sign-in.
- `acr` and `amr` disappear on reuse unless the login application sends them again.
- A silent request needs remembered consent. The client setting `skip_consent` does not replace it. Hydra still calls the consent application every time.
- With `oauth2.pkce.enforced`, a request without PKCE is refused only after login and consent. IAM refuses it before.
- Reuse keeps the issuer's session ID, and `prompt=login` creates a new one. The `sid` in the ID token is the one the login application saw.
- Sessions can be ended one at a time. Repeated and unknown IDs also answer 204, so delivery can be retried.
- A login or consent challenge can be accepted again after use, so IAM binds its own evidence to it. Challenges are over 1 KB long.
- After a login ends, a silent request fails with `login_required`, but its access token keeps working. Ending the person's consents revokes the token, and so does using its authorization code twice.
- Ending a login that was accepted but not yet stored has no effect. After `login_consent_request` has passed, nothing is stored.
- ID tokens are signed with the newest private key of the set `hydra.openid.id-token`. A key signs from the moment it is added, and older ones stay published until deleted. A public half added alone is published and does not sign.
- With opaque access tokens Hydra still makes and publishes a key in `hydra.jwt.access-token`. Nothing is signed with it, but applications trust it like the other, because both are in one list. So whoever replaces the keys after a leak deletes both sets. That does not revoke access tokens.
- An `id_token_hint` at sign-out is refused unless the key that signs now made it, also while its own key is still published. No route here offers sign-out at the issuer.
- When a whole set is deleted, Hydra makes a new key the next time it needs one.
- The admin API and the `hydra` command return private keys, also when a key is created, unless the command gets `--public`. This version refuses the setting `jwks.admin_api.expose_private_keys`.
- The refresh grant is refused with `unauthorized_client`, and `offline_access` with `invalid_scope`.

`openid-client` 6.9.1, in the demo application and in the portal, keeps the issuer's keys for five minutes, in memory. It asks again about an unknown key only when its copy is at least a minute old. Measured by `bun run test:keys`:

- Right after a key is added that signs at once, sign-ins fail for up to a minute. Open sessions go on, because nothing reads the ID token after sign-in.
- A key whose public half was published more than a minute before it signs is accepted at once. Other clients may keep keys longer.
- A token signed with a deleted key passes until the copy is five minutes old, the application meets the new key with a copy over a minute old, or it restarts.

## Not built yet

- Any scope but `openid`. Names, addresses and roles [come without one](integrations/claims.md).
- Refresh tokens and back-channel logout.
- Sign-in through another identity provider.

## References

[Login and consent in Hydra](https://www.ory.com/docs/oauth2-oidc/custom-login-consent/flow) · [Running Hydra in production](https://www.ory.com/docs/hydra/self-hosted/production) · [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html) · [OAuth security best practice](https://www.rfc-editor.org/rfc/rfc9700.html)
