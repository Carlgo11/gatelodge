# What an application must do

An application signs people in with OpenID Connect. It can then use the [private check API](check-api.md) for live decisions and step-up. Which ones work is in [compatibility](compatibility.md).

| In the application's settings | Value |
|---|---|
| Issuer, or discovery address | `https://issuer.example.com`, or with `/.well-known/openid-configuration` |
| Authorization address | `https://issuer.example.com/oauth2/auth` |
| Token address | `https://issuer.example.com/oauth2/token` |
| Address of the keys | `https://issuer.example.com/.well-known/jwks.json` |
| Userinfo, sign-out, revocation | Leave empty. They do not exist here |
| Scope | `openid` and nothing else |
| PKCE | On, with S256 |
| Client authentication | `client_secret_basic`, in the header |
| What identifies a person | `sub`. It never changes and is never used again |

Most applications need only the issuer, the client ID and the secret, and read the rest from the discovery document. The edge serves that itself, and it lists only what works here. It is there even while Hydra is down, so watch the address of the keys to see whether the issuer works.

## The rules

- Use the authorization code flow with PKCE S256, a new code challenge for every sign-in, and `state` and `nonce` of at least 8 characters each. One [exception](#applications-that-send-no-nonce) exists for the nonce.
- Send one exact, registered HTTPS callback. The response mode is `query`.
- Authenticate at the token endpoint with `client_secret_basic` and a secret of at least 32 characters, kept on a server.
- Ask for the scope `openid` and nothing else.
- Validate issuer, signature, audience, expiry and nonce, and never use the ID token as an access token. Some libraries trust the TLS connection and skip the signature unless told otherwise, `openid-client` among them.

A request may contain `max_age`, `acr_values` and `prompt` with the value `none` or `login`. Anything the service cannot honor is refused, because ignoring it would weaken the request: another `prompt`, repeated parameters, unknown `acr_values`, `request`, `request_uri`, `registration`, `claims`, `id_token_hint`, `audience`, `resource` and `authorization_details`.

The ID token has the person's ID in `sub`, the [evidence](../IDENTITY.md#evidence) in `auth_time`, `acr` and `amr`, the issuer's session in `sid`, and `urn:sso:session_ref`. The last one names the application's own session at IAM. It works only together with that application's certificate. A name, an address and roles are there only if [the application's entry says so](claims.md), whatever a request asks for.

## Applications that send no nonce

Some applications never send a nonce, and a sign-in without one is refused with `missing_nonce`. Look for a setting that turns it on first. If there is none, you can allow it for that one application, with `nonce: optional` in [its entry](../administration/applications.md#the-entry). Then [register the change](../administration/applications.md#register-a-change). It applies from the next sign-in, and the audit log records it. Taking the line out and registering again brings the requirement back.

**What it costs.** The nonce and PKCE each stop someone from using a stolen authorization code in another browser. Without the nonce only PKCE is left, and it depends on the application making a new code challenge every time. So IAM remembers each challenge that has opened such an application for 30 days, and refuses it the second time with `repeated_challenge`. That covers every request of the application, with a nonce or without, so adding one to a stolen link is no way around it. That finds an application that always sends the same one. It does not stop a code that was stolen from the first sign-in. If you see `repeated_challenge` again and again, set `nonce` back to `required` and stop using the application until it is fixed.

- PKCE S256, exact callbacks, `state` and the client secret are required as before. A nonce that is sent must have at least 8 characters.
- A completed sign-in cannot be repeated by going back or reloading its first address, also with a nonce. It is refused with `repeated_challenge`. Starting again in the application works.
- The portal can never be such an exception.
- An application that keeps the same challenge for a while needs [one more exception](#applications-that-repeat-a-code-challenge).

**Never put a fixed nonce into an application's settings to get past this rule.** It satisfies the check, protects nothing and hides the problem.

### Applications that repeat a code challenge

Cloudflare Access, for one, sends no nonce and keeps one code challenge for as long as its own session in the browser lasts. Its first sign-in works, and the next ones are refused with `repeated_challenge`. For such an application only, add `challenge: session`:

```yaml
nonce: optional
challenge: session
```

The same sign-in to this service can then use the challenge again in that application. Everyone else is still refused, and so is the same person after they signed out and in again, or in another browser. The default is `challenge: once`. Both changes [are registered](../administration/applications.md#register-a-change) and audited like the nonce. Without `nonce: optional` the setting is refused, so the portal can never have it.

**What it costs.** It relies on the application giving each browser a challenge of its own. Then a stolen code is of use only in the browser session that holds the matching verifier. PKCE, `state`, exact callbacks, the client secret and the one minute that a code lives stay as they are. What gets weaker is how soon a mistake shows: an application that sends everybody the same challenge is found at the second sign-in to this service, not at the second sign-in to the application. Until then, somebody with a browser session there could use a code stolen from someone else.

**What else was considered.** To allow it to one person for some hours would mean fewer refusals, but a challenge that everybody shares would stay hidden where only one person uses the application. To allow it always would hide it for good. To allow nothing keeps such applications out.

**To take it back**, remove the line and register the change. Challenges work once again from the next sign-in. Those that were used before stay used.

If such an application refuses someone after they signed out of this service, they have to sign out of the application too, or wait until it makes a new challenge.

## Limits of clients that only speak OIDC

IAM keeps its promises about sessions only for applications that ask it. For a client that uses nothing but OIDC:

- **Its session is its own.** Limits, revocation and policy changes reach it at its next sign-in. Set the client's own session limit to the longest delay you can accept.
- **It may ignore evidence.** IAM still enforces the application's age limit and methods at every sign-in, whatever the client does.
- **It may not ask for fresh evidence.** Without `max_age`, `prompt=login` or `acr_values`, a sign-in may reuse earlier evidence within the application's age limit.
- **It cannot use step-up.** That takes the private check API.
