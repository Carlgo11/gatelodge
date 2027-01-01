# Architecture

One Bun and Hono code base in `apps/iam` contains the login site, the administration portal, a private API for applications, a worker and a few offline jobs. It depends on three other services:

- **PostgreSQL** holds people, credentials, sessions, grants and the audit log.
- **Ory Hydra** is the OIDC issuer. It signs tokens and asks the login service who someone is.
- **Cerbos** evaluates versioned policies.

```text
Browser ── application or portal ── redirect ── Hydra, public issuer
  │                                                  │
  └──────────── login and consent ◀──── redirect ────┘
                       │
                  login service ── private ── Hydra admin API
                       ├── PostgreSQL (audit log and queue included)
                       └── private ── Cerbos ◀ checked copy of the reviewed policies

Application backend ── client certificate ── private check API ── login service
Worker ── queue in PostgreSQL ── Hydra session deletion
```

Lines show logical calls, not open ports. Browsers reach only the issuer, the login host, the portal host and the applications. The portal is an OIDC client with its own host, session and cookie, like any other application. The [threat model](THREAT-MODEL.md) says what each connection must prove.

## Programs

The container image runs all of these. The command chooses which. Each has its own database role or certificate, so give each only its own secrets.

| Command | Purpose | Environment |
|---|---|---|
| `apps/iam/src/main.ts` | Login site, portal and check API | `SSO_CONFIG` |
| `apps/iam/src/worker.ts` | Ends sessions at the issuer, deletes old change records and code challenges | `SSO_CONFIG`, `SSO_WORKER_PASSWORD_FILE`, `SSO_WORKER_CERTIFICATE`, `SSO_WORKER_KEY` |
| `apps/iam/src/operator.ts <command>` | [Offline administration](operations/operator.md) | `SSO_CONFIG`, `SSO_OPERATOR_PASSWORD_FILE`, and `SSO_APPLICATIONS` for the catalog |
| `apps/iam/src/provision.ts` | Writes the clients to Hydra | `SSO_CONFIG`, `SSO_PROVISIONER_CERTIFICATE`, `SSO_PROVISIONER_KEY`, `SSO_CLIENT_SECRETS` |
| `apps/iam/src/migrate.ts migrations/iam` | Applies [database migrations](DATA.md#migrations) | `MIGRATE_DB_HOST`, `MIGRATE_DB_PORT` (5432), `MIGRATE_DB_PASSWORD_FILE`, `MIGRATE_DB_TLS` (`verify` or `local-plaintext`), `MIGRATE_DB_CA_FILE` |

The login service and the worker read their certificates only at the start. With `SSO_CERTIFICATE_RESTART_MINUTES` they end themselves for [new ones](operations/certificates.md), at a random time within so many minutes. Set it only where something starts them again after an ordinary end.

`SSO_CLIENT_SECRETS` is a directory with one file per client ID. Each secret has at least 32 characters.

The login service listens without TLS on loopback only: port 3000 for browsers, port 3001 for applications. A proxy in the same network namespace must terminate mutual TLS in front of both. On port 3001 the service believes the header `x-sso-service`, so that proxy must overwrite it with the name from the caller's certificate. Hydra's admin API and Cerbos need such a proxy too. The [Helm chart](deployment/install.md) has the rules of these proxies under `files`, and `deploy/dev` uses the same ones.

Attempt limits are kept in memory. Each process counts for itself and starts from zero after a restart.

## Configuration

`SSO_CONFIG` names a JSON file. It is read at startup. Unknown fields and invalid values stop the start, and the message names the field but never its value. Wrong [policy files](AUTHORIZATION.md#expected-policies) do not: people can then sign in, but open nothing. Nothing is inferred from request headers.

| Field | Meaning |
|---|---|
| `issuer`, `loginOrigin`, `adminOrigin` | HTTPS origins on three separate hosts |
| `rpId` | WebAuthn relying party ID. Must equal the login host |
| `trustedProxies` | Exact IP addresses that may state a visitor's address and host. If empty, all visitors behind a proxy share one attempt limit |
| `trustRoots` | Files with one currently valid CA certificate each, for the private network |
| `policyVersion` | The only policy revision that can decide |
| `policyService` | `origin`, `certificateFile` and `keyFile` for Cerbos, and `policies`, a read-only copy of the policy directory |
| `issuerAdmin` | `origin`, `certificateFile` and `keyFile` for Hydra's admin API |
| `database` | `host`, `port`, `name`, `user` (`iam_runtime`), `passwordFile` and `tls`: `{ "mode": "verify", "caFile": … }` or `{ "mode": "local-plaintext" }` |
| `clients` | `clientId`, `serviceIdentity`, `callbacks`, and optionally `confirmed`, `launch` and `state`. See [applications](administration/applications.md#on-a-plain-server) |
| `sessions` | `absoluteMinutes` (5 to 1440, default 480) and `idleMinutes` (1 up to the absolute limit, default 30) of the SSO session |
| `timeZone` | For policies that weigh the time of day. Default `UTC` |
| `checksPerMinute` | Calls one application may make to the check API. 60 to 1,000,000, default 3000 |
| `passwords` | Optional. [Turns on passwords](IDENTITY.md#passwords) |
| `portal` | Optional. [Turns on the portal](administration/portal.md#turn-the-portal-on) |
| `branding` | Optional. [Name, logo, colors and messages](administration/branding.md) |

Rules that are easy to miss:

- Changing `rpId` invalidates every passkey. Choose a stable login host before anyone enrolls.
- No other configured host may lie below `rpId`, because a page there could use its passkeys. Public suffixes such as `co.uk` are not detected.
- A callback belongs to one client and is never on the issuer, login or portal host.
- A service identity is lowercase and cannot be `iam`, `edge`, `pdp`, `hydra-admin`, `hydra-provisioner` or `revocation-worker`.
- Use `local-plaintext` only for a database on the same host. The service does not check where the database is.
- The policy directory may contain only plain files named like `project.yaml` or `project_test.yaml`, with no links, and only [allowing rules](AUTHORIZATION.md#policies).

## Installation boundary

Each installation has its own issuer, passkey domain, keys, directory and policies. There is no shared control plane. A new one has no sample people, clients or grants. The demo applications and their clients exist only in `deploy/dev`.

## Not built yet

- Changing a registered application's name, actions or resources.
- Attempt limits shared between several copies of the login service.
