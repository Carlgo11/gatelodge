# Connect your first application

This connects Grafana, from its file to somebody signing in. It needs [an installation](../deployment/install.md) with an owner. Other applications work the same way with [settings of their own](../integrations/compatibility.md).

The settings of Grafana were tried by hand with version 13.4.1 and the evaluation site, not on Kubernetes.

Two things about Grafana to accept first:

- **It sends no nonce**, so it needs an exception. [What that costs](../integrations/requirements.md#applications-that-send-no-nonce).
- **People appear under a long ID**, such as `e07e1541-2c0e-…`. This service passes on no names or addresses, and Grafana insists on an address, so it gets the ID in its place.

## 1. Describe it

Make `../installation/applications/grafana.yaml`, with your host. [The portal can write it](../administration/applications.md#write-the-file-in-the-portal) too:

```yaml
applications:
  grafana:
    serviceIdentity: grafana
    name: Grafana
    callbacks: [https://grafana.example.com/login/generic_oauth]
    launch: https://grafana.example.com/
    nonce: optional
```

[What each field means](../administration/applications.md#the-entry). Then check it:

```sh
ssoctl config validate ../installation --chart deploy/helm/gatelodge
```

## 2. Give it a secret, then upgrade

The secret has to be there first, or the upgrade ends with `Left out: grafana`. The first command writes it into a private file, which you also need in step 4.

```sh
ssoctl app secret grafana ../grafana-secret.yaml
kubectl -n gatelodge patch secret gatelodge-clients --patch-file ../grafana-secret.yaml
helm upgrade gatelodge deploy/helm/gatelodge -n gatelodge --wait \
  -f ../installation/installation.yaml \
  -f ../installation/applications/grafana.yaml
```

From now on every upgrade needs this file too, and [the files of all other applications](../deployment/upgrade.md#upgrade).

## 3. Register it

```sh
ssoctl app apply
```

It shows what it will register and asks. [Without `ssoctl`](../operations/operator.md#in-kubernetes), run the operator's `register-applications`.

Grafana is now on the portal's *Applications* page.

## 4. Set up Grafana

Give Grafana these environment variables, with your hosts and the secret from step 2, and restart it. They are written as in an env file, not for a shell:

```ini
GF_SERVER_ROOT_URL=https://grafana.example.com/
GF_AUTH_GENERIC_OAUTH_ENABLED=true
GF_AUTH_GENERIC_OAUTH_NAME=Single sign-on
GF_AUTH_GENERIC_OAUTH_CLIENT_ID=grafana
GF_AUTH_GENERIC_OAUTH_CLIENT_SECRET=...
GF_AUTH_GENERIC_OAUTH_AUTH_URL=https://issuer.example.com/oauth2/auth
GF_AUTH_GENERIC_OAUTH_TOKEN_URL=https://issuer.example.com/oauth2/token
GF_AUTH_GENERIC_OAUTH_SCOPES=openid
GF_AUTH_GENERIC_OAUTH_USE_PKCE=true
GF_AUTH_GENERIC_OAUTH_EMAIL_ATTRIBUTE_PATH=sub
```

- Leave `GF_AUTH_GENERIC_OAUTH_API_URL` unset. It is for userinfo, which does not exist here.
- If the issuer's certificate comes from a private CA, name its file in `GF_AUTH_GENERIC_OAUTH_TLS_CLIENT_CA`. Never turn the check off.
- Grafana does not check the signature of the ID token by default, and trusts the TLS connection it came through. To check it too, add `GF_AUTH_GENERIC_OAUTH_VALIDATE_ID_TOKEN=true` and `GF_AUTH_GENERIC_OAUTH_JWK_SET_URL=https://issuer.example.com/.well-known/jwks.json`. With a private CA, use `SSL_CERT_FILE` in place of `TLS_CLIENT_CA`, which Grafana ignores when it gets the keys.

## 5. Give access and sign in

1. In the portal, [give yourself or a group access](../administration/people.md#give-access) to Grafana. Owners have none by themselves.
2. Open Grafana and choose the button for single sign-on. After the passkey you are in, as a *Viewer*. Grafana is also in the list at `https://id.example.com`.

**To give someone another role in Grafana**, sign in there with its own `admin` account, whose form stays beside the new button. Grafana refuses the change unless you set `GF_AUTH_GENERIC_OAUTH_SKIP_ORG_ROLE_SYNC=true`. The role then stays after the next sign-in. This was tried with *Editor*.

## If it fails

| What you see | Cause |
|---|---|
| *Login provider denied login request* | Grafana says this for every refusal, and its own log has the reason. `The nonce is missing`: step 3 was left out after `nonce: optional`. `access_denied`: the person has no access. `invalid_scope`: `SCOPES` is not `openid` |
| *Provider didn't return an email address* | `EMAIL_ATTRIBUTE_PATH` is missing |
| *Failed to get token from provider* | Look in Grafana's log. An unknown authority means that Grafana does not trust the CA . `invalid_client` most often means a wrong client secret, also if the text next to it blames `client_secret_post`: after a refusal Grafana tries that method too. Compare the secret, and keep the method |

For anything else see [troubleshooting](../operations/troubleshooting.md#signing-in-to-an-application-fails).

## When access ends

**An open Grafana session goes on.** Grafana asks only at the sign-in, so whoever loses access is refused the next time, not at once. Its sessions last up to 30 days by default. When someone leaves, close their account and delete their keys in Grafana too. [Ways to shorten the delay](../integrations/compatibility.md#how-long-access-lasts-after-you-take-it-away).

Signing out of Grafana ends only its own session. The next sign-in there may need no passkey.
