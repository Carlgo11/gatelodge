# Threat model

This file is about the design. To report a vulnerability, see [SECURITY.md](../SECURITY.md).

What needs protecting: identities, evidence of authentication, signing keys, group assignments and the audit log. The local network, browser input, forwarded headers, ordinary users, old application sessions and unrelated workloads may all be hostile. An internal address grants nothing.

**What this does not contain.** The login service verifies passkeys and passwords and writes sessions, so whoever controls it can impersonate anyone, including an owner. The database limits what they can destroy: they cannot assign owners, reverse a revocation, rewrite the audit log or prevent offline recovery once it is stopped. A compromised worker gives no access, but it can hold locks that block administration until it is stopped. A compromised issuer, host or database administrator is not contained either. Nobody has audited the project independently.

## Trust boundaries

| Caller → destination | Trust required | Refused |
|---|---|---|
| Browser → issuer | TLS, a registered client and exact callback. Only authorization, token, discovery and key routes are open | Unregistered redirects, unused flows, the admin API |
| Browser → login site or application | Exact origin, state, host-only session cookie and CSRF token | Forwarded headers from anyone but a trusted proxy, cross-origin writes, reused artifacts |
| Browser → portal | Its own host, app and cookie. Exact origin and CSRF token for every write, an active owner for every read | The login session's cookie, a reference the issuer has stored, a change made by following a link |
| Edge → login service | Mutual TLS on a private route. Only the edge may state a visitor's address | Direct connections and other workloads |
| Application → check API | The client certificate, on a separate port, and that application's own session reference | A person's ID as input, unknown resources, another application's reference |
| IAM → Hydra admin API | Mutual TLS and a list of methods and paths per workload. The login service answers login and consent requests, the worker ends sessions, the provisioning job writes clients | Public access, client management by the login service |
| IAM → Hydra token endpoint | The same private route and certificate, with the portal's client secret. Token exchange, discovery and signing keys only | Any other public route, an unsigned answer, an answer about another person |
| IAM → Cerbos | Mutual TLS, the exact question repeated and the accepted policy revision | Checks by browsers, an allow after an error or timeout |
| Login service → PostgreSQL | Its own role with least privilege. Verified TLS across hosts | A role with more rights than reviewed |
| Worker → PostgreSQL | Its own role: reads the queue and the issuer's session IDs, records results, deletes change records and used code challenges past their age | Queueing work, reading people, session secrets, audit data, what a change says or which application used a challenge, deleting anything recent |

IAM calls nothing but PostgreSQL, Hydra and Cerbos.

Hydra's admin API and Cerbos cannot check who calls them, so each listens on loopback behind a proxy that does. Never publish them, PostgreSQL or the service's own ports. Let no other workload reach them around the proxy. In Kubernetes, deny traffic by default and give service accounts no API token they do not need.

## Threats

| Failure | Safeguard | Acceptance |
|---|---|---|
| Stolen invitation or replayed ceremony | Short lifetime, atomic claim, a session that can only enroll | I01–I03, I06 |
| Wrong site, origin or person | Library verification, exact configured values and session binding | I03–I04 |
| Guessed, reused or phished password | Always with a code that works once, uniform answers, limits per visitor, accepted per application, no control over credentials | K01–K03 |
| Session theft or stale privilege | New secret at sign-in, absolute and idle limits, live checks, bound proofs | S01–S03 |
| An owner who loses their only passkey, or a service that takes it from them | An owner needs one, and is offered a spare. The database keeps the last one of every active owner, and one owner who is set up, also against the login service and two attempts at once. Only the offline role sets [how many](IDENTITY.md#how-many-passkeys-an-owner-needs), and the login service reads it under the same lock. **Remains:** a lost passkey counts until it is revoked, so with one each the owner who stays can be one who has lost it. Then only offline recovery helps. Two synced passkeys fall together with the account of the password manager | W2-1–W2-5 |
| Escalation of scope or role | Exact grants, protected owners, targets from the registry | P01–P05 |
| Concurrent changes | Locks, effects compared again, single-use proofs | A01–A03 |
| Misleading edit of a person | Owner with a passkey, old and new value on the confirmation, fixed owner addresses, no address changed by the person themselves, earlier sign-ins ended when an ended account is extended | A01–A03 |
| Confirmation that hides or misstates access | Every right is listed, including one that is implied, with everything that people beyond the first page gain or lose. Names cannot hold hidden or reordering characters | A03, I04 |
| Self-service that reaches too far | The person comes from the session only. Renaming touches the label of their own live credential and needs a sign-in with a passkey. With a password they only see their applications | I04, K03, P05 |
| Application list that leads elsewhere | Addresses come from the service configuration and must be on a host of that client's callbacks | P05 |
| Compromised application or confused client | Own claims only, references bound to one application, separate certificates | O01–O04 |
| Stolen authorization code used in another browser | PKCE S256 checked by IAM and Hydra, a nonce, client secret, exact callback. Applications named as exceptions may leave out the nonce. Their code challenges work once, in requests with a nonce too, which finds one that never changes. Hydra 26.2.0 has given tokens to up to four uses of one code at the same moment, and refused every later one. That is the issuer's behaviour, and this service cannot change it. Each use still needs the verifier and the client secret, and a code lives one minute. IAM decided about the person and the access before the code existed, and applications that ask it later get the current answer. **Remains:** a code stolen from the first sign-in with such a challenge | O01, O05, O06 |
| Refusals caused on purpose to fill the log or learn something | Fixed reasons, nothing from the request, ten lines a minute for each reason and application, no audit entry. Nothing about people is explained | U1-4 |
| The issuer promises what does not work, and an application relies on it | The edge serves a description of its own, compared with the issuer and the open routes | O07 |
| Policy outage or faulty extension | Fail closed, bounded timeouts, declared and dated facts | P04, X01, X02 |
| Other policies than reviewed | The version holds a digest of the content. A checker in front of Cerbos compares the files with it, and Cerbos can only read the checked copy. IAM checks its own files the same way and accepts answers for that version only. This does not prove that nobody replaced the checker too, which whoever controls the host or the deployment can do. IAM cannot see whether it ran | P07, PV9 |
| Cerbos takes one condition for another | The service refuses policies that group the same expressions in two ways. It accepts only the parts of a policy file that it knows, so no derived roles or constants. `test:cerbos` notices when a new version behaves differently | P06 |
| Policy view that misleads or gives too much away | Owners only, one check for it. Shown from the bytes that were hashed, called expected. No words for what they cannot say exactly. No way to change anything. Next to grants only what is also needed, never that someone gets in, and compared with Cerbos in `test:cerbos` | PV1, PV11 |
| A policy aims at one person | No IDs are sent. The service accepts only expressions that use named facts and names from the catalog. `test:cerbos` compares that check with what Cerbos does. A key or signal that identifies someone is left for review to find | PV5, PV6 |
| The policy workspace shows another decision than the real one | Every decision comes from the pinned Cerbos, and the question of a new passkey check from the code of the login service. Without an answer it says so, never "denied". It says how many cases it ran and never that two versions are equal. Skipped cases, unread files and expressions without words are named. **Remains:** requests that no case is about | P2-2, P2-5, P2-6, P2-8 |
| A change in the policy workspace alters or opens more than asked | Only the condition or rule that changes is written. The result is read again, and refused if it is not what was asked for, or if a comment elsewhere would be lost. Rules add up. Each made-up case runs again without each source and each optional fact, and an allow that appears that way is an error. The image takes no settings or programs from the folder it checks. The login service never loads it, and it cannot reach an installation | P2-3, P2-4, P2-7 |
| Signed in while policies are wrong | IAM starts with an evaluator that never answers, so every decision is `unavailable`. No code or token without a decision. The start log, the audit log and the portal say so | PV7, PV8 |
| A policy locks everyone out, owners included | Before an upgrade with the chart the policies are asked, and a refusal is shown. Recovery policies open the portal for owners and nothing else. They need the access that deploys, not the portal | PV8, PV10 |
| An upgrade drops the policies of the installation, loses an application or moves the login host | A job compares with the installed settings first, without network, secrets or rights in the cluster. **Remains:** `helm rollback`, `--no-hooks` and a partial sync in Argo CD skip it, and [some mistakes](deployment/upgrade.md#what-the-check-refuses) show only afterwards | PV9, U1-1, U1-2 |
| An application that was turned off or removed works again, through a file, an upgrade or an older backup | Settings and database both have to say enabled, for sign-in, sessions, decisions, operations and the portal's lists. The file of a removed one closes it before any command has run after a restore. Removed is final in the database: its ID is refused, and no role can give anything in it. Its file may go only if the values name it. **Remains:** once the file is deleted, an older backup closes nothing by itself if somebody adds one with that ID again. A disabled application is only paused, so sessions within their limits count again, also one from a code that was used meanwhile | U2-4–U2-6, U2-9 |
| An application opens again under older, looser rules or with a sign-in method that was turned off | Registration applies the rules of an application while its file still disables it, and `enable-application` applies them in the same transaction. The login service keeps one closed that accepts a method that is off, and its old sessions too. **Remains:** if the file is enabled first, the old rules count until `register-applications` runs. The upgrade warns, but does not refuse, or every stricter rule would cause an outage | U2-4, U2-6 |
| Access that outlives its application | Removing it ends its grants, direct ones too, and its sessions in one transaction, waits for a session being opened and is audited. **Remains:** its client stays at the issuer until somebody deletes it. No sign-in gets through without IAM | U2-9 |
| An upgrade that stops halfway | Hydra's migrations come first, those of the login service last and all at once. **Remains:** if one fails, the old Hydra may run on tables of the new one, and only a backup undoes that. After them, an earlier login service may run but not start again, so [the upgrade has to be finished](deployment/upgrade.md#if-it-stops-halfway) | D01 |
| A forged download | The release job checks every file against the workflow, commit and tag that made it, and runs none. Whoever downloads can [check the same](deployment/install.md#check-a-release). **Remains:** no release has been made yet, so this has never run | None |
| The evaluation site reached from the network | It listens on this computer only, which relies on Docker 28 or newer. The limits are in [its guide](getting-started/evaluate.md) | U1-9 |
| One-time code in a file, or a wrong answer about it | `ssoctl` starts nothing unless both its ends are a terminal, and calls a lost connection an unknown outcome. It cannot notice a recorded terminal | U1-6 |
| `ssoctl` started in a folder of somebody else, or shown hostile text | It reads no settings of Bun and no programs from there, uses no shell, and replaces letters that a terminal obeys. It trusts the caller's environment. **Remains:** the `owner` commands show the output of the operator's pod unfiltered, so a hostile image could forge it | U1-5 |
| A name in the cluster that acts as an option, such as `--server=…`, and sends the caller's token elsewhere | Every name is checked against the form that Kubernetes allows, in one place, before it is in a command, and comes after `--` where `kubectl` takes that | U2-7 |
| A change that nobody saw, or a wrong answer about it | `ssoctl` shows the plan and asks, and the operator makes only the plan with the same digest. A removal and a recovery need the client ID or the address typed. Enabling is refused if other sessions or grants would return than were shown. Without the command's own answer the outcome is unknown, also if the database or the operator was lost after the change, and "gone" at the issuer counts only in the issuer's own words | U2-1, U2-9 |
| Two operators at once, or one with another version | One name for the job of every change, removed only by whoever made it, with a deadline. Another version of program, chart or image may read but not change. Reading has a job of its own name, so it cannot hold up a recovery | U2-2, U2-3 |
| Status or diagnosis that calms or tells too much | What could not be seen is `cannot tell`. Dates come from the certificates. Logs and messages are searched for fixed sentences and never shown. **Remains:** the right to read Secrets for the certificates includes their keys, and `ssoctl` only refrains from asking for them | U2-7 |
| Finding out which applications exist | Whoever opens an application that is off, removed or unknown sees one page. **Remains:** that page hides nothing from somebody who looks closer. The issuer names its error in the address, and a silent request is answered to the application only if it is known. Client IDs are not secrets. |
| Exposed private API | Isolated networks and workload certificates | B02 |
| Metrics that tell too much, or a new way in | Off by default. A port, a certificate and a network rule of their own, and one page behind them. Labels are words of the program only. **Remains:** a reader learns how much the service is used, and when | U3-2, U3-3 |
| A wrong, broken or expired certificate takes the place of a working one | Checked before use: key, dates, names, signature. nginx tests its configuration, looks at what it then serves, and goes back if that is wrong. The login service tries the database before it ends, except when the private CA has another key. The copies of the keys are in memory only. **Remains:** whoever can write these Secrets can replace them with good ones of their own, as before | U2-8 |
| A leaked certificate goes on working | There is no list of revoked ones. The guide replaces the private CA and restarts everything at once. The certificates of a year are long for an unnoticed leak | U2-8 |
| Disclosure of secrets or personal data | Tests that search the logs, audit access for owners only, change records deleted with age | A04–A05 |
| Traces of a change erased | The login service cannot delete change records, the worker only old ones. Neither can alter the audit log | A05 |
| Loss of issuer, credentials or control plane | Offline recovery, and a rehearsed restore | I05, R01–R02, U4-6 |
| A restore brings back what was revoked, or opens halfway | `ssoctl restore` keeps everything stopped until what came back is ended, and stops it again after a failure. Its progress is a file beside the backup, so before it goes on, the operator has to see in the databases that they are the ones it loaded and that what came back was ended. **Remains:** whoever starts Helm without `stopped=true` opens the service for as long as it takes to notice | U4-3 |
| A backup that is read or replaced | Private files, no password in a command, verified TLS. `backup.json` finds damage. **Remains:** it is no signature, and a restore runs the dump with the highest rights. Encrypt and protect backups as you do the database | U4-1, U4-2 |

## Browser and request controls

- Cookies are host-only (`__Host-`), Secure, HttpOnly and SameSite=Lax. Lax, because people arrive from other sites on their way through a sign-in.
- Pages load only their own scripts, styles, images and fonts, cannot be framed, are not cached and send no referrer.
- The login site accepts 60 writes a minute from one visitor, and the portal 120. Password sign-in has [limits of its own](IDENTITY.md#passwords). An IPv6 /64 counts as one visitor. Page loads are not limited, and an attacker with many networks is not stopped, so put a limit upstream too, most of all with passwords on.
- Bodies are limited to 64 KB on the login site and 16 KB on the portal and the check API.

The service logs the matched route, status, duration and correlation ID, never the URL, the visitor's address or anything typed. A refused sign-in adds a fixed [reason](operations/troubleshooting.md#signing-in-to-an-application-fails) and the ID of a configured client. It logs an error's type, never its message, because libraries can quote input. Keep to that in proxies and database logs. Never log cookies, assertions, tokens, codes, secrets or complete callback addresses.

## Recovery

[Troubleshooting](operations/troubleshooting.md) says what to do, by what you see. Rehearse [recovering an owner](administration/people.md#an-owner-lost-their-passkeys) and [a restore](operations/backup-restore.md#restore) on a copy before you depend on this service. Keep a way to reach the cluster, network and database that does not need this issuer. Never work around a failure by allowing by default.

## Not built yet

- Metrics of other parts than the login service, and of what an operator does. Watch the audit log for owner recovery.
- Export of the audit log. Its append-only rights do not protect against a database administrator.
- Replacing the password key, or Hydra's system secret, while keeping what they protect.
