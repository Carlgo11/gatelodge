# Manage applications

For the first one, follow [Connect your first application](../getting-started/first-application.md). This page has every setting, and how to change and remove an application. Applications cannot be changed in the portal, because then whoever takes over an owner's session could send sign-ins elsewhere.

## The entry

Each application has a file of its own, such as `applications/wiki.yaml`. The name of the entry is the client ID, which cannot change later:

```yaml
applications:
  wiki:
    serviceIdentity: wiki
    name: Wiki
    callbacks: [https://wiki.example.com/auth/callback]
    launch: https://wiki.example.com/
    policy: { idleMinutes: 60, methods: [passkey] }
    resources: [{ kind: project, key: handbook, label: Handbook }]
    actions: { project: [read, deploy] }
```

| Field | Meaning |
|---|---|
| `serviceIdentity` | The name in the application's certificate, in small letters. Not `metrics-reader`, which reads [the metrics](../operations/metrics.md) |
| `name` | What people see |
| `callbacks` | Exactly where the application takes people back after signing in. HTTPS only |
| `launch` | Where people open it from their list. On a host of one of the callbacks. Without it the application is listed without a link |
| `hidden` | `true` leaves it out of [My apps](#in-my-apps). `false` by default |
| `icon` | Its picture in [My apps](#in-my-apps). Without one it gets the first letter of its name |
| `confirmed` | Where the browser returns after a [step-up](../integrations/check-api.md). On such a host too |
| `nonce` | `required`, the default, or [`optional`](../integrations/requirements.md#applications-that-send-no-nonce) |
| `challenge` | `once`, the default, or [`session`](../integrations/requirements.md#applications-that-repeat-a-code-challenge). Only with `nonce: optional` |
| `claims` | What the ID token says beyond the person's ID. Nothing by default. [Names, addresses and roles](../integrations/claims.md) |
| `resources`, `actions` | Only for applications that ask for [live checks](../integrations/check-api.md), or get [roles](../integrations/claims.md#roles) |
| `state` | `enabled`, the default, [`disabled`](#turn-an-application-off) or [`removed`](#remove-an-application) |

| `policy` field | Meaning | Default |
|---|---|---|
| `absoluteMinutes` | Longest session, up to 43,200 (30 days) | 480 |
| `idleMinutes` | Idle limit, at most the absolute one | 30 |
| `maxAuthenticationAgeMinutes` | Oldest sign-in it accepts, or `null` for any live SSO session | `null` |
| `methods` | [Sign-in methods](branding.md#sign-in-methods) it accepts. The service checks this against the recorded evidence | `["passkey"]` |
| `requiresDeviceEvidence` | Refuses everyone, because no source of such evidence exists | `false` |

The session limits are those of the application's session at IAM. An application that never asks IAM [has limits of its own](../integrations/requirements.md#limits-of-clients-that-only-speak-oidc).

An action belongs to a kind of resource, so applications that share a kind list the same actions. Each kind needs a [policy](../AUTHORIZATION.md#policies). The page *Policy requirements* of the application in the portal says what the policies need for each action. A resource may have a fixed `id` (a UUID).

## In My apps

People see the applications they can open, and what each one learns about them. What else they may do in it is not listed.

**To leave one out**, set `hidden: true`. That only tidies the list. Everyone who could open the application still can, and owners still see it in the portal. To take access away, end it [on the page of the person or group](portal.md).

**To give one a picture**, set `icon` to one of these:

- A name from [Simple Icons](https://simpleicons.org), such as `icon: grafana`. It is the last part of the icon's address there, in small letters. The icons come with Gatelodge, and are drawn in white on the color of the brand, or in black if that is very light. Newer ones come with later versions.
- The name of an SVG, PNG or WebP file of at most 256 KB, such as `icon: wiki.svg`. Square ones look best.

The card takes on the color of the brand, or that of the top left corner of your own image.

With Helm, put all the files into one ConfigMap. Together they have to stay below 1 MiB:

```sh
kubectl -n gatelodge create configmap gatelodge-icons --from-file=icons/
```

```yaml
branding:
  icons: { configMap: gatelodge-icons }
```

Helm doesn't see what is in it. After another picture with the same name, restart the login service. Without Helm, `branding.iconsFolder` is the absolute path of the folder.

An address of an image on another site is refused, because these pages load nothing from elsewhere. Otherwise that site would learn who signs in here, and when. An icon that is missing or can't be used stops nothing. The letter stays, and the check before an upgrade or the log of the login service says why, as `branding`.

The names and logos of Simple Icons are trademarks of their owners, and some ask for [more than the license does](https://github.com/simple-icons/simple-icons/blob/develop/DISCLAIMER.md).

## Write the file in the portal

*Applications*, then *Connect an application*, asks for a name, client ID, callback and address, and writes such a file to download. It checks the answers as `ssoctl config validate` does, against the applications that are there. Then it lists the commands that are left.

Nothing is changed or stored, and it shows no secret. The answers stand in the address of the page, so they can end up in the log of your proxy. For `resources`, `actions`, several callbacks or passwords, edit the file afterwards.

## Register a change

1. Change the file and [upgrade](../deployment/upgrade.md#upgrade) with the files of all applications. This also tells the issuer.
2. Run `ssoctl app apply`. It shows what it will change and asks first. `ssoctl app plan` only shows it.

Callbacks, `launch`, `confirmed`, `hidden` and `icon` need only step 1. Shorter limits apply to open sessions at once, longer ones only to new sessions and later activity. A changed `nonce`, `challenge` or `claims` applies from the next sign-in.

Names and labels can change, and resources and actions can be added. Each application is changed completely or not at all.

**A registered resource or action cannot be taken out**, because access and the history refer to it. The plan says so with `can't`. Leave it in the file, and end the access to it in the portal.

[Without `ssoctl`](../operations/operator.md#in-kubernetes), run the operator's `plan-applications` and `apply-applications` in a new operator. One that was started before the upgrade does not know the change.

## Turn an application off

There are two ways, and either is enough. An application works only while its file and the database both say so. The portal always works, and cannot be turned off.

- **At once:** `ssoctl app disable wiki`. Every request it makes is denied from then on. No file and no upgrade turns it on again, only `ssoctl app enable wiki`.
- **In its file:** `state: disabled`, and upgrade.

To turn it on again after its limits, methods or nonce rule changed, keep this order, or it opens under the old ones:

1. Upgrade with the changes, while the file still says `state: disabled`.
2. Run `ssoctl app apply`, which applies those rules to disabled applications too.
3. Take the line out and upgrade. The upgrade warns about this order every time, because only the database knows whether step 2 was done.

If the operator turned it off, `ssoctl app enable wiki` applies those rules. If you took the line out too early, run `ssoctl app apply` now.

Its sessions and the access given in it stay, and count again afterwards. `app enable` shows how many sessions and grants come back, and is refused if the numbers are different by the time you answer. It first applies what changed in the file meanwhile, and refuses if it cannot.

Neither stops an upgrade or another application. If a disabled one lists other actions for a kind of resource than one that is on, or the ID of its resource, `ssoctl app plan` says so and it stays as it is.

Without `ssoctl`, the operator's commands for this are `disable-application wiki`, `enable-application wiki --expect=SESSIONS,GRANTS`, `register-applications` and `plan-applications`. For one application alone, `enable-application wiki` also applies the rules that are missing.

## Replace a client secret

This makes a new secret, for a new application or in place of a leaked one:

```sh
ssoctl app secret wiki ../wiki-secret.yaml
kubectl -n gatelodge patch secret gatelodge-clients --patch-file ../wiki-secret.yaml
```

Then [upgrade](../deployment/upgrade.md#upgrade), which gives it to the issuer, and put the same value into the application. Between the two, nobody can sign in there. The file is written for you alone and never over another one. Keep it with your other secrets, or delete it.

Without `ssoctl`, write such a file yourself: `{"stringData":{"wiki":"..."}}`, with the output of `openssl rand -hex 32`.

## Remove an application

This is final. The client ID is never used again, so nobody gets it together with what was given to the one before.

1. Take its name out of [your own policies](policies.md), if you have any, and pack them again. Policies that name an application that is removed are refused, earlier files too.
2. Set its state and [upgrade](../deployment/upgrade.md#upgrade). From then on nobody can sign in to it, and IAM answers none of its questions. A sign-in from the minutes before can still be completed, and an application that never asks IAM keeps [its own sessions](../integrations/requirements.md#limits-of-clients-that-only-speak-oidc), so stop the application itself too. Everything but these lines can go:

   ```yaml
   applications:
     wiki:
       serviceIdentity: wiki
       state: removed
   ```

3. End it:

   ```sh
   ssoctl app remove wiki
   ```

   This shows how many grants and sessions end, and asks for the client ID. It ends them in the database first, those given to people directly too, then deletes the client at the issuer, and says `Done` only when both have forgotten it. If it stops before that, run it again.

**The client secret stays** in the Secret for clients, where nothing uses it any more. Take it out:

```sh
kubectl -n gatelodge patch secret gatelodge-clients --type=json -p '[{"op":"remove","path":"/data/wiki"}]'
```

**Keep the file** for at least a year, and as long as your oldest backup. An older backup has the application open again, and only the file closes it. The file also keeps its `serviceIdentity` from another application while the old certificate may still be valid. With cert-manager no new one is made, but the Secret with the old one stays until you delete it.

An upgrade without the file is refused. When you may delete it, be sure that step 3 was done, or an old file would bring all access back later and nobody would be asked. Then name it in your values for that upgrade:

```yaml
confirmForget: [wiki]
```

A file that says something else than `removed` again is refused too. If you have not run step 3 yet and want the application back, add `confirmReturn: true` to its file for one upgrade. Bring it back with `state: disabled` first, and [turn it on in this order](#turn-an-application-off). Otherwise it opens under the rules from before.

A new application cannot have the fixed ID of a resource that a removed one had. `register-applications` refuses only the new one and exits with 1.

The login service writes to its log at every start which applications the settings removed but step 3 has not, and which are registered without a file.

**Without `ssoctl`**, step 3 is `remove-application wiki --confirm=wiki` in [a new operator](../operations/operator.md#in-kubernetes), and then at the issuer:

```sh
kubectl -n gatelodge exec deployment/gatelodge-hydra -c hydra -- \
  hydra delete oauth2-client wiki --endpoint http://127.0.0.1:4445
```

## On a plain server

Without the chart, two files hold the same settings. A `state` has to be in both, and nothing there checks for a file that was forgotten. `clients` in [the service configuration](../ARCHITECTURE.md#configuration) has `clientId`, `serviceIdentity`, `callbacks`, `confirmed` and `launch`:

```json
{
  "clientId": "wiki",
  "serviceIdentity": "wiki",
  "callbacks": ["https://wiki.example.org/auth/callback"],
  "launch": "https://wiki.example.org/"
}
```

The catalog, which `SSO_APPLICATIONS` names, is a list with the rest. Both must have the same clients:

```json
{
  "clientId": "wiki",
  "name": "Wiki",
  "nonce": "required",
  "policy": { "idleMinutes": 60, "methods": ["passkey"] },
  "resources": [{ "kind": "project", "key": "handbook", "label": "Handbook" }],
  "actions": { "project": ["read", "deploy"] }
}
```

Put the secret, of at least 32 characters, into the directory of client secrets. Run `operator register-applications`, then the provisioning job, and restart the service. Both can be repeated. The provisioning job reads each client back after writing it, and reports clients at the issuer that the configuration does not have. It leaves those of removed applications alone. It cannot delete any.
