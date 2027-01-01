# Compatibility

What an application needs is in [requirements](requirements.md). This page says what is known about real ones. It has three levels, and only the first is a test of this service:

- **Tested**: signed in against this service.
- **Expected**: not tried against this service. Each entry says what the expectation rests on.
- **Does not work**: with the reason.

A newer version can behave differently. No application here is tested automatically, apart from the project's own.

## Tested

Automated tests sign in to the portal and the demo application, also with [a name, an address and roles](claims.md). Both use `openid-client` 6.9.1.

The others were tried once by hand, in December 2026, with the evaluation site in Docker, a private CA with certificate checks on, and Chromium with virtual passkeys. All three need [`nonce: optional`](requirements.md#applications-that-send-no-nonce). None was tried on Kubernetes, with a real device, or with [claims](claims.md), which came later.

| Application | Callback | People there | Known problems |
|---|---|---|---|
| Grafana 13.4.1 | `/login/generic_oauth` | Under their ID, as *Viewer* | [Every setting and the problems](../getting-started/first-application.md) |
| Forgejo 17.0.5 | `/user/oauth2/NAME/callback`, with the name of the source | Choose a user name and type an address the first time | [Make an administrator first](#forgejo) |
| Paperless-ngx 3.6.3 | `/accounts/oidc/ID/login/callback/`, with the slash and the `provider_id` | Choose a user name the first time | [New people have no rights](#paperless-ngx) |

### Forgejo

**Make a local administrator before you turn this on.** Forgejo makes its first account the administrator, whoever that is.

Set `ROOT_URL` to the public address, and run this as Forgejo's own user:

```sh
forgejo admin auth add-oauth --name sso --provider openidConnect \
  --key forgejo --secret ... --scopes openid \
  --auto-discover-url https://issuer.example.com/.well-known/openid-configuration
```

- With a private CA, its file was put into `/etc/ssl/certs/` of the container.
- Without access the person sees *The authorization request was denied*.
- Forgejo writes the whole callback address to its log, with the code in it. The code works once, and only with the client secret, but keep those logs private.
- Linking to accounts that exist already was not tried.

### Paperless-ngx

Written as in an env file, not for a shell:

```ini
PAPERLESS_URL=https://paperless.example.com
PAPERLESS_APPS=allauth.socialaccount.providers.openid_connect
PAPERLESS_SOCIALACCOUNT_PROVIDERS={"openid_connect":{"OAUTH_PKCE_ENABLED":true,"SCOPE":["openid"],"APPS":[{"provider_id":"sso","name":"Single sign-on","client_id":"paperless","secret":"...","settings":{"server_url":"https://issuer.example.com","fetch_userinfo":false}}]}}
```

- Without `fetch_userinfo: false` the sign-in ends with a server error, because there is no userinfo.
- With a private CA, `REQUESTS_CA_BUNDLE` named its file.
- Someone new sees *Error loading settings* until they have permissions in Paperless-ngx. Giving them there was not tried.
- Without access the person reads *Login Cancelled*, as if they had canceled it themselves.

## Expected

| Application | What to know | Rests on |
|---|---|---|
| Argo CD 3.6.7, web page | Needs `nonce: optional`. Its session is the ID token, so it signs in again every 5 minutes. Its rights can follow [roles](claims.md#roles) in the claim `groups` | Tried with Hydra and a copy of this service's checks |
| Proxmox VE 9 | Scope `openid`, and `query-userinfo` set to 0 | Its source |
| Nextcloud with `oidc-login` 3.4.0 | Needs settings that nobody has worked out yet | Its source |
| Immich 4.0.1 | Needs `nonce: optional` and [an address](claims.md#addresses). **It gives whoever has an address the account with that address**, if nobody signed in to it this way before | Its source |
| Node-RED 5.0.12 | Its usual module has no PKCE, so it needs a small one of your own on `openid-client` | Its source |

## Does not work

| Application | Why |
|---|---|
| Gitea 29.0.0 | No PKCE. Seen with Hydra and a copy of this service's checks. The others below were only read |
| Home Assistant with `hass-oidc-auth` 1.4.0 | Always asks for `profile`, and sends the secret in the body |
| Jellyfin with `jellyfin-plugin-sso` 4 | The same, and no nonce |
| Nextcloud with `user_oidc` 8.13.0 | Always sends `claims` |
| Argo CD, command line | No client secret, a callback without HTTPS, and asks for refresh tokens |

## How long access lasts after you take it away

These applications do not use [live checks](check-api.md). They ask this service only when someone signs in, so an open session outlasts the access. With Grafana this was seen: the open session went on after a reload, and a new sign-in was refused.

| Application | Its own session, by default |
|---|---|
| Grafana | 7 days idle, 30 days at most |
| Paperless-ngx | 3 weeks |
| Argo CD | 5 minutes |
| Proxmox VE | 2 hours, renewed for as long as it is used |

The lengths were read in the source or the documentation. Only Argo CD's end after 5 minutes was seen. Forgejo's is not known here, and with "remember me" it may be weeks.

- **Shorten the application's own session** to the longest delay you can accept. In Grafana that is `login_maximum_lifetime_duration`, which was not tried here.
- **When someone leaves**, also close their account in the application and delete the keys they made there. Those often have no end.
- **Signing out** in the application does not sign the person out here, and signing out here does not end the application's session. No application can be told, because back-channel logout does not exist here.
- **If minutes matter**, use an application that can ask the [private check API](check-api.md). The demo application shows how.

## Tell us about another one

Say the version, the settings and what you saw, and leave out secrets and real addresses. [Contributing](../../CONTRIBUTING.md) says how to send a change.
