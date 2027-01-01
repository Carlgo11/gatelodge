# Troubleshooting

Find what you see. Never get past a problem by turning off a certificate check, allowing by default or putting a fixed value where a random one belongs.

**Where to look first**

- **An error page of this service** shows a reference. It is the `correlationId` in the log of the login service. Search for it in the portal under *Audit log* too if a person was refused something. A request that was refused before anyone was asked, such as one for an application that is turned off, is only in the log.
- **Logs.** They hold no addresses of pages, no names and nothing typed:

  ```sh
  kubectl -n gatelodge get pods
  kubectl -n gatelodge logs deployment/gatelodge-iam -c iam | grep -v '"status":200' | tail -50
  ```

  Other services are `edge`, `worker`, `hydra` and `cerbos` in place of `iam`, both times. With Docker Compose, `docker compose logs iam`.
- **`ssoctl diagnose`** names what is wrong, the first cause first, with the next step and the place on this page. `ssoctl status --database` shows everything it can see. Both change nothing.
- **Before you change anything**, `ssoctl preflight` checks Secrets, certificate, database and network.

| What you see | Go to |
|---|---|
| A passkey cannot be created or is refused | [Passkeys](#a-passkey-cannot-be-created-or-used) |
| The application shows an error after the sign-in | [Sign-in to an application](#signing-in-to-an-application-fails) |
| An application is missing from somebody's list | [Missing application](#an-application-is-missing-from-the-list) |
| Somebody is refused who should have access | [Access denied](#access-is-denied-unexpectedly) |
| Nobody can open anything | [Policy service](#the-policy-service-is-unavailable) |
| `helm` ends with an error | [Installation or upgrade](#an-installation-or-upgrade-fails) |
| The site does not answer, or the browser warns | [Certificate or address](#the-site-does-not-answer-or-its-certificate-has-expired) |
| *Sign-outs still being sent* in the audit log | [Sign-outs](#sign-outs-are-not-delivered) |
| No owner can sign in | [Owner](#no-owner-can-sign-in) |
| A key or a certificate may have leaked | [Leaked keys](#a-key-may-have-leaked) |

## A passkey cannot be created or used

| What you see | Meaning | What to do |
|---|---|---|
| A certificate warning before the page | Browsers refuse passkeys after one, even if you click through | [Repair the certificate](#the-site-does-not-answer-or-its-certificate-has-expired) |
| *That code can't be used* | It was used, replaced, mistyped or is older than 15 minutes | Give [a new invitation](../administration/people.md#invite-someone). For the first owner, `ssoctl owner rotate` |
| *The passkey prompt was closed* | Closed, timed out, or the device has no way to verify the person | Set a PIN, fingerprint or screen lock, or use another device |
| A second passkey is refused | The same device or password manager holds the first one | Use another one, such as a security key |
| An owner who has added a passkey cannot sign in | They never chose *Finish* | Open `/enroll` again within 15 minutes, in the same browser if it was not closed since. After that, give a new code: `ssoctl owner rotate` for the first owner, `ssoctl owner recover` for others |
| The page for an owner shows no *Finish*, or *This passkey can't be removed* | The operator asked for [more passkeys](../administration/people.md#ask-owners-for-more-than-one-passkey), or it is the only one | Add another one first |
| *That passkey couldn't be verified* | It took longer than two minutes, was removed, or belongs to somebody else | Try again. Look for *Couldn't sign in* in the audit log |
| No passkey is offered, for everybody | The login host has changed. Passkeys belong to the old one | [Put the old host back](../deployment/upgrade.md#change-a-host) |
| *Too many attempts* for many people at once | All visitors seem to have one address | [Say how the proxy passes it on](../deployment/install.md#behind-another-proxy) |

## Signing in to an application fails

First see whether this service refused:

```sh
kubectl -n gatelodge logs deployment/gatelodge-iam -c iam | grep -E 'signInRefused|issuerRefused' | tail
```

**With `signInRefused`**, the request of the application is wrong. The application gets a sentence about it in `error_description`. Only for `unknown_client` and `application_not_open` the person sees *This application can't be opened* here instead, the same page for both. The log has the reason, and `client` if it is a configured one:

```json
{ "at": "…", "correlationId": "…", "signInRefused": "missing_nonce", "client": "wiki" }
```

| `signInRefused` | What to change |
|---|---|
| `missing_nonce`, `short_nonce` | Turn on the nonce in the application, or see [applications that send no nonce](../integrations/requirements.md#applications-that-send-no-nonce) |
| `missing_pkce`, `unsupported_pkce_method`, `malformed_code_challenge` | Turn on PKCE with S256. An application without it cannot be used |
| `repeated_challenge` | The application has `nonce: optional`, and a code challenge came twice. Usually somebody reloaded the first address of a sign-in that was complete, or went back to it. That is refused also when the application sends a nonce. Start again in the application. If it happens to [an application that repeats its challenges](../integrations/requirements.md#applications-that-repeat-a-code-challenge), allow that there. If it happens at every sign-in, [stop using the application](../integrations/requirements.md#applications-that-send-no-nonce) |
| `short_state` | The application must send a `state` of at least 8 characters |
| `missing_openid`, `unsupported_scope` | Set the scope to `openid` |
| `unregistered_callback`, `other_client`, `unknown_client` | Compare the client ID and callback in both. Upgrade after a change, which tells the issuer. `unknown_client` can also mean that its file was forgotten in the last upgrade: add it and upgrade again |
| `application_not_open` | `ssoctl app plan` says why. Then `ssoctl app apply`, or `ssoctl app enable` if it was turned off. If both say enabled, it may still accept a method that is turned off. The log of the login service names it at the start: run `ssoctl app apply`, then restart the login service |
| `unsupported_parameter`, `repeated_parameter` | Turn off what adds it. `parameter` names it if it is a known one |
| `unsupported_response_type`, `unsupported_response_mode`, `unsupported_prompt`, `malformed_max_age`, `unexpected_audience`, `unexpected_address` | Go back to the application's defaults for the code flow |
| `unmet_assurance` | The application's `methods` do not include what its `acr_values` ask for |

**With `issuerRefused`**, or if the application shows an explanation that is not in the log: Hydra finds some mistakes before IAM is asked, such as a short `state`, another scope or another response type. The application then gets Hydra's own explanation, and IAM logs nothing. If Hydra does not know the client or the callback, or gets a request object, the person sees that page too, and the log says `issuerRefused` with `invalid_client` or `invalid_request`. Anyone can open that page, so take it as a hint.

At most ten lines a minute are logged for each reason and application, because anyone can cause them without signing in. Nothing from the request is in them, and nothing goes to the audit log.

**With nothing in the log**, the request was fine:

- The application says `access_denied`: a person was refused. [Look in the audit log](#access-is-denied-unexpectedly). The application is not told why.
- It says `temporarily_unavailable`: [the policy service](#the-policy-service-is-unavailable) gave no answer.
- It says `login_required`: the sign-in took too long, or cookies were lost on the way. Start again in the application.
- The browser came back to the application, and then it failed: the application could not get or check the token. Look in its own log. Usual causes are another client secret than in `gatelodge-clients`, a CA it does not trust, a clock that is wrong, or no way from its server to the issuer's address. If it asks for userinfo, [turn that off](../integrations/requirements.md).

## An application is missing from the list

The list at `/` on the login host shows what the person was given and what is on. The policies can still refuse it when they open it: see [below](#access-is-denied-unexpectedly).

1. **Is it on the portal's *Applications* page?** If not, run [`ssoctl app apply`](../administration/applications.md#register-a-change).
2. **Does the person's page show access to it?** If not, [give it](../administration/people.md#give-access).
3. **Is it listed without a link?** It has no `launch` address.

## Access is denied unexpectedly

In the portal, open *Audit log* and choose the person, or search for the reference. The entry says *Refused* and why. The person's page shows what they were given, and what blocks it.

| Reason | What to do |
|---|---|
| Not admitted | They may do something in the application but not open it, or have nothing there. Give access |
| No grant | They may open it, but were not given this action on this resource |
| Account inactive | The account is not set up, suspended, expired or removed |
| Sponsor inactive | The guest's sponsor is suspended, expired or gone. Choose another one |
| Application disabled | Its file is missing or says `disabled` or `removed`, or somebody ran `ssoctl app disable`. `ssoctl app plan` shows which |
| Device evidence missing | `requiresDeviceEvidence` is on, and refuses everyone. Turn it off, or leave the application closed |
| Unknown operation | The application asked about a resource or action that is not registered |
| Not owner | Only owners can open the portal |
| Policy | They have the grant, and a [policy](../administration/policies.md) refuses. The entry leads to the rules that can apply. It does not say which condition failed |
| Policy unavailable, policy answer too old | [The policy service](#the-policy-service-is-unavailable) |
| Facts changed | Something about their access changed during the check. Try again |

Access that was just given starts at once, or at its start date in UTC. In an application that asks only at sign-in, the person has to sign in again.

## The policy service is unavailable

People can sign in, but nothing opens. Every decision is `unavailable`, because no answer never counts as a yes.

```sh
kubectl -n gatelodge get pods -l app.kubernetes.io/component=cerbos
kubectl -n gatelodge logs deployment/gatelodge-iam -c iam | grep -E '"started":true|policyAnswers' | tail -3
```

- **`"policies":"none"`**: the policy files are wrong, and `problem` says how.
- **Cerbos does not start, or has another version than the login service expects**: [compare them](../administration/policies.md#deploy-them).
- **Both run with the same version**: a certificate between them may have ended. [Look at the dates](certificates.md#look-at-the-dates) and restart both.
- **It answers, but refuses everyone**: [replace the policies](../administration/policies.md#when-policies-lock-everyone-out).

## An installation or upgrade fails

**Refused before anything changed.** Helm shows a message from the chart, or lines with `WRONG`. The old version runs on. [What each one means](../deployment/upgrade.md#what-the-check-refuses).

**Failed later.** Look at the jobs and pods first:

```sh
kubectl -n gatelodge get jobs,pods
kubectl -n gatelodge get events --field-selector type=Warning --sort-by=.lastTimestamp | tail
```

| What failed | Where the reason is | State, and what to do |
|---|---|---|
| Migration | `logs -l app.kubernetes.io/component=migrate`, as below | The old version runs, [perhaps on tables of the new Hydra](../deployment/upgrade.md#if-it-stops-halfway). A wrong database address shows only after about two minutes |
| Anything after the migrations, or an upgrade that was interrupted | `get pods` | The old version may still run, but [may not start again](../deployment/upgrade.md#if-it-stops-halfway). Run the same upgrade again soon |
| The login service, with `more rights than the service may hold` | `logs deployment/gatelodge-iam -c iam` | It is older than the database. Finish the upgrade |
| The policy check, although `stopped` is set | [The log of the job](../deployment/upgrade.md#what-the-check-refuses) | `stopped` does not skip your policies. Add [`policies.recovery`](../administration/policies.md#when-policies-lock-everyone-out), which replaces them |
| Provisioning, `UPGRADE FAILED` with a post-upgrade hook | `logs -l app.kubernetes.io/component=provision` | **The new version runs already**, and all other applications work. `Left out` names an application without [a client secret](../administration/applications.md#replace-a-client-secret). `clients that are not configured` names one whose file is missing. Put it back, or [remove the application](../administration/applications.md#remove-an-application). Correct it and upgrade again. There is nothing to clean up |
| A pod that stays in `ContainerCreating` | The events | A Secret is missing, has another name or lacks an entry. If it is the login service, nobody can sign in. The old edge goes on until the new one is ready |
| A pod that starts again and again | `logs deployment/gatelodge-iam -c iam --previous` | The message names the setting. If you cannot correct it soon, upgrade with the last settings that worked |
| The edge has no address, and Helm says all is well | `get service gatelodge-edge` | [Something else has port 443](../deployment/install.md#what-you-need) |

```sh
kubectl -n gatelodge logs -l app.kubernetes.io/component=migrate --all-containers --ignore-errors --tail=-1
kubectl -n gatelodge logs -l app.kubernetes.io/component=provision --all-containers --ignore-errors --tail=-1
```

A Secret that is damaged now can go unnoticed until the next restart. `ssoctl preflight` finds that before.

## The site does not answer, or its certificate has expired

[Look at the dates](certificates.md#look-at-the-dates): in the Secret, and what browsers get.

- **The one in the Secret has expired**: renew it and replace the Secret. The edge loads it within two minutes. If the edge does not run, its log says what is wrong with the files.
- **Browsers get an older one than in the Secret**: the edge refused the new one. [Its log says why](certificates.md#what-the-logs-say).
- **Browsers get 502**: for some seconds this is normal when the login service is replaced. Otherwise the edge does not reach the login service, or a private certificate has ended. Look at the pods, and [restart everything](certificates.md#restart-by-hand).
- **Browsers get 500, or no answer when many are connected**: nginx has no connection or file left. It does not log such errors, because it would quote the request with codes in it. Look for a status of 500 or more in the log of the edge, and run `ssoctl diagnose`. A wrong configuration or certificate still stops nginx with a sentence in its log.
- **`421`, or no connection for one name**: that name is not one of the three in `hosts`. In the log of the login service, one for `/` every 30 seconds is only the health check.

Never tell people to click through the warning. Passkeys do not work then, and they would learn to do it on a false page too.

## Sign-outs are not delivered

The service has already ended the sessions and denies access. Only the issuer has not been told, and that gives nobody access. The worker tries for about 36 minutes, and then the audit log says *Failed. Run the retry command*.

1. Find out why. `outcome` is `unavailable` if the issuer cannot be reached:

   ```sh
   kubectl -n gatelodge logs deployment/gatelodge-worker -c worker | grep '"revocation"' | tail
   ```

2. Repair the connection. Often Hydra is down, or a certificate has ended.
3. Run `ssoctl retry-revocations`. It also helps if a removed person can't be erased for more than an hour.

Applications that never ask this service keep their own sessions until those end. That is [their limit](../integrations/requirements.md#limits-of-clients-that-only-speak-oidc), not a failure here.

## No owner can sign in

- **Everybody else is locked out too**: it is not the passkeys. See [the policy service](#the-policy-service-is-unavailable) and [the certificate](#the-site-does-not-answer-or-its-certificate-has-expired).
- ***This account can't open Administration***: the person is no owner, or the policies refuse owners. [Replace the policies](../administration/policies.md#when-policies-lock-everyone-out).
- **The passkeys are lost**: [recover the owner](../administration/people.md#an-owner-lost-their-passkeys). If there is another owner, they can keep things running meanwhile.
- **The first setup was never finished**: `ssoctl owner rotate`.

## A key may have leaked

- **Of a service or an application**: [replace the certificates](certificates.md#replace-a-leaked-certificate).
- **A client secret**: [replace it](../administration/applications.md#replace-a-client-secret).
- **A signing key**: [replace the signing keys](certificates.md#replace-the-signing-keys).
- **The operator's password, or a backup with the folder `secrets`**: whoever has it can become an owner. Stop the service, change the passwords of the database roles and in the Secret, and look for `owner.added` and recoveries in the audit log. The password key and Hydra's system secret cannot be replaced yet.
