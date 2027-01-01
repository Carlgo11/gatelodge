# Storage

IAM keeps everything in one PostgreSQL database, in the schema `iam`. It needs PostgreSQL 17 or newer, because the startup check of rights uses the `MAINTAIN` privilege. The tests run on version 18. Hydra has a database and a role of its own, and IAM never reads it.

## What is stored

| Table | Contents and invariants |
|---|---|
| `installation`, `owners` | One row of bootstrap state. Owner assignments, which only the offline role can create |
| `principals` | People: address, name, kind, sponsor, state, end, version, session epoch and a random WebAuthn handle. A guest has a sponsor and an end. Addresses are unique among people who are not removed |
| `invitations` | Digest, purpose, issuer and expiry. At most one is open per person |
| `credentials` | Passkeys (public key, counter, backup flags) and passwords, with label and time of revocation. A passkey ID stays unique after revocation, so it can never move to another account |
| `password_secrets` | Argon2id hash, authenticator secret sealed with a key outside the database, last used time step and wrong codes. Erased with the credential |
| `ceremonies` | WebAuthn challenges as digests, what they are bound to, and when they were claimed, verified and spent. Each new attempt deletes up to ten that are older than an hour |
| `authentication_events` | Who authenticated, when, with which credential and method. Immutable |
| `sessions`, `rp_sessions`, `provider_sessions` | SSO sessions, application sessions, and which evidence stands behind each session at the issuer. Bearer secrets are stored only as digests |
| `used_challenges` | For applications that may leave out the nonce: a digest of each code challenge that opened one, a digest of the consent request it answered, and the time. Where one sign-in may use it again, the ID of that sign-in too. Otherwise nothing about people |
| `groups`, `memberships`, `grants` | Groups are flat. One with a person instead of a name holds what only that person was given. Memberships and grants have a period, an actor and perhaps a reason. They are ended, never edited. Overlapping duplicates are refused |
| `applications`, `resources`, `permissions` | The registry. Only the offline role writes it. An application is enabled, disabled or removed. Removed is final and keeps the row, so that nobody gets the client ID again |
| `operations` | Changes an application asked a person to confirm, with the values shown |
| `changes` | Changes an owner prepared: request, shown effects, expiry and time made. Never an invitation code |
| `audit_events` | Sequence, UTC time, type, actor, target, outcome, reason code, correlation ID and details. Append-only |
| `policy_starts` | The policy files the login service was started with: version, digest, or what was wrong, the time, and when that version first answered. Nothing about people, and no decision reads it. Kept for good, one row for each change |
| `outbox`, `deliveries` | The queue of what the issuer has to end or forget: sign-outs, and one entry for each sign-in with [claims](integrations/claims.md), with the person's ID. Kept for good, like the audit log. The login service can add to it, and reads only the view `deliveries`, which says for whom and when but not what |
| `idempotency` | Lets a caller of the group functions repeat a request safely for 24 hours. The portal does not need it |

## Roles

Create these roles before migrating. The names are fixed.

| Role | May |
|---|---|
| `iam_migrate` | Own the database `iam` and change its schema |
| `iam_runtime` | Serve requests. Cannot change the schema, create owners, write the registry, undo a revocation, or change or delete audit entries |
| `iam_operator` | Bootstrap, recovery, the registry and retrying the queue |
| `iam_worker` | Read the queue and the issuer's session IDs, record results, and delete change records and used code challenges past their age. Cannot read what a change says, or which application used a challenge |

Migration 0023 brought these rights, and no others:

| Role | On | May |
|---|---|---|
| `iam_operator` | `applications.nonce`, `applications.challenge` | Change them. Nothing on `used_challenges` |
| `iam_runtime` | `applications.nonce`, `applications.challenge` | Read them, as every column there |
| `iam_runtime` | `used_challenges` | Add rows, and read all but the time. The database sets the time. No changing or deleting |
| `iam_worker` | `used_challenges` | Read the time, and delete rows older than 30 days |

Migration 0024 brought these, all for the offline role:

| Role | On | May |
|---|---|---|
| `iam_operator` | `applications.removed_at` | Set it once. The database refuses to change it, to enable a removed application, and to remove the portal |
| `iam_operator` | `grants.revoked_at` | End a grant, never undo that. Nothing else in a grant |
| `iam_operator` | `public.iam_migrations.name` | Read it, to say which migrations are missing |

Migration 0025 brought one, for the offline role:

| Role | On | May |
|---|---|---|
| `iam_operator` | `installation.owner_passkeys` | Set [how many passkeys an owner needs](IDENTITY.md#how-many-passkeys-an-owner-needs), from 1 to 5 |

Migration 0026 brought these:

| Role | On | May |
|---|---|---|
| `iam_runtime` | `policy_starts` | Read it, add a row, and set once when its version answered. The database sets the time of the start. No other change, no deleting |

Migration 0027 brought one, for the offline role:

| Role | On | May |
|---|---|---|
| `iam_operator` | `applications.claims` | Set what an application learns about people. Never anything for the portal |

Since 0024 a new grant on a resource of a removed application is refused for every role. One that is written at the same moment as the removal can remain. It opens nothing, and removing again ends it. The service itself waits for a removal and refuses.

The login service and the worker compare the rights they hold with a list in `database.ts` and refuse to start if they hold more. A migration that grants a right must extend that list, so every new right is reviewed twice.

## Migrations

- Files in `migrations/iam` are named like `0001_name.sql`. All pending ones run in one transaction under a lock.
- Never change or remove an applied file. A misnamed, missing or modified file stops the run, and so does transaction control inside a file.
- There are no automatic down migrations. Newer files say in a comment how to go back.
- Migrations 0009 and 0010 stop if an account lacks a unique, usable address, and say how to correct it.

## State transitions

- An account goes from pending to active, and between active and suspended. A wipe makes it pending again. Offline recovery makes an owner recovering until they finish a new setup. Removed is final.
- Expiry is judged when it is read, so no job has to run on time. A guest is blocked while the sponsor is not active.
- An application works only while the database and the settings both say enabled. The settings can close it at any time, and never open what the operator disabled.
- Suspension keeps memberships. A wipe and a removal end them.
- The service cannot change a person's kind or an owner's address. The database refuses both.

## Transactions

- One advisory lock serializes administrative changes. The order is always administration, then the person, then what belongs to them. A sign-in takes a shared lock on the person. The clock is read after the last wait, so access that ended while waiting does not count.
- A lock is waited for at most five seconds. No transaction stays open while a person or a remote service answers.
- A change, its spent confirmation, its audit entry and its queued sign-outs are committed together. If the audit entry cannot be written, nothing changes.
- A refusal is recorded in a transaction of its own. At most 100 a minute are recorded for each person, kind of failure, reason and application, because callers can cause them at will. Everyone who is not signed in shares one such count.
- Local denial never depends on a remote call. The queue is delivered at least once, and [failed work stays visible](OIDC.md#how-sessions-end).

## Retention

Change records hold names, addresses and reasons. The worker deletes them every hour: a year after the change was made, or 90 days after one that nobody confirmed ran out. They are also the only record of what an edited person was called before. The database refuses an earlier deletion, so a compromised worker cannot hide a recent change.

The worker also deletes used code challenges after 30 days, the longest that a session of an application can last. The database refuses an earlier deletion here as well.

Nothing else is deleted with age. Keep this in mind before adding real people:

- The audit log keeps reasons, and which fields of a person changed. It shows people under their current names.
- A removed person's name and address stay in `principals` until an owner erases them on that person's page. The account stays under a neutral name, because the audit log refers to it. Erasing does not reach change records, which go with age, or anything typed as a reason or as the name of a group.
- **Hydra's database holds the name, the address and the roles** of each sign-in to an application that [gets them](integrations/claims.md#where-the-values-stay), readable, until the worker has ended that consent. So a removed person can be erased only after that.
- Values that an application asked someone to confirm stay in `operations`.
- Backups keep deleted records and erased names until the backups are removed. After [a restore](operations/backup-restore.md#restore), erase the same people again.

## Not built yet

- Retention for anything but change records and used code challenges.
