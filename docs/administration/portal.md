# The administration portal

The portal runs on a host of its own and is for owners only. Owners are admitted by their assignment. No grant can open it, and it takes passkeys only.

| Page | What an owner can do |
|---|---|
| Overview | Where the portal opens. What needs attention, the latest changes, what this service can see with the time, and what it can't. A new installation has [the first steps](#the-first-steps) here |
| People | Search, filter by status and invite members and guests |
| Person | See assigned access, which group gives it and what the policies also need, groups, sign-in methods and sessions. Edit details, give access, sign out everywhere, suspend, resume, wipe, remove, erase the name of someone removed, and replace or cancel an invitation |
| Groups | Create, rename and archive. Add and end memberships and access |
| Applications | Each has five pages: what it is at a glance, access to see and give, its configuration and where its file differs, what the policies need, and recorded activity. *Connect an application* [writes a file](applications.md#write-the-file-in-the-portal). The registry itself changes only [offline](applications.md) |
| Policies, under Applications | Read the policies this service expects: each rule in a line, with what it needs besides the grant, and the source to copy or download. Names kinds of resource that no policy is about. Nothing there changes them |
| Audit log | Filter by view, person and days in UTC, and search names, events or a reference. A refusal by policy leads to the rules that can apply to it today. Shows sign-outs that have not reached the issuer |
| System information | Read where people sign in, the issuer, the limits of a sign-in, whether passwords are on, and the policy version this service expects. Says what the service can't know. Nothing there changes anything |

The pages call the portal *Administration*. Its sections are on the left, or in one line that unfolds on a narrow screen. The menu with your name leads to your own pages and has two ways out:

- **Close administration** ends only the portal's session. It doesn't sign you out.
- **Sign out** leads to the login site, which asks once and then ends your sign-in in this browser and the portal with it. Only the login site can end that, and a link alone never does. Applications [may keep a sign-in of their own](../integrations/compatibility.md).

If the policy files are wrong, nobody can open an application. Every page then says so and leads to the reason.

People, groups and the audit log have pages of 50. Lists inside a page stop at 200 entries and say so. The reference on an error page finds every entry of that request in the audit log. There is none if the request itself was refused, which [only the log of the login service](../operations/troubleshooting.md) says. A decision for an application has the ID the application was given instead. If a portal session is over, the refusal is recorded for the person whose session it was, who need not be the one who tried.

Two pages on the login host are for everyone. Their menu offers *Administration* to owners only:

- `/` lists the applications that the person was given and that are on. The policies can still refuse one. One is linked if its client has a `launch` address, and can have [an icon or be left out](applications.md#in-my-apps).
- `/profile` needs a sign-in with a passkey. People add, rename and revoke their own ways to sign in and end their own sessions. Only an owner changes a name or an address.

## What the overview says

- **Needs attention** holds only what this service knows to be wrong: too few passkeys of your own, wrong policy files or a policy service whose last answer failed, kinds of access without a policy, sign-outs that could not be delivered, and applications that differ from their files, have none, or are marked as removed without `ssoctl app remove`. If it is empty, it says that other things are not checked.
- **Applications are compared** with the files the service read when it started. After an upgrade, `ssoctl app apply` ends a difference.
- **Latest changes** looks at the last 5,000 entries of the audit log. Many access decisions can push a change out. The audit log still has it.
- **Not checked here**: certificates, versions, running services and backups. `ssoctl status` tells about the first three.

### The first steps

They follow from facts: a second passkey, a connected application, a group with access to one, another person who is set up, and a sign-in to an application. What was done once counts, also if it is over. They disappear when all but the spare passkey is done. *Hide these steps* puts a cookie into this browser and changes nothing else. What needs attention stays visible.

## How a change is made

Every change by an owner takes three steps.

1. **Prepare.** IAM checks the owner and the values, makes the change, notes what became different and undoes it. It stores the request and those effects for five minutes. The effects cover the person, the guests they sponsor, or the members of the group. Access that starts later or waits for something is listed with that date or reason.
2. **Confirm.** The login site shows the stored copy, never values from a link, and asks for a passkey. Only the SSO session that the portal session came from can confirm.
3. **Make.** In one transaction IAM checks the session and the owner again, spends the confirmation, makes the change from the stored copy and compares the effects with what the owner saw. If anything differs, nothing happens and the owner has to start over.

Limits and consequences:

- A preview names the first 30 people. For the others it counts them and lists everything any of them gains or loses.
- One confirmation can cover several steps, for example a new group with its access and first person. All of it is made or none. Each step has its own audit entry.
- Giving a right inside an application also gives the right to open it, for whatever part of that time the group lacks it. The confirmation lists that too.
- A change is made once. An invitation code is shown once and stored nowhere. If it is lost, replace the invitation.
- One portal session can have 20 changes waiting. One change can give 40 rights. A preview is stopped if a step takes the database more than three seconds, because others wait for the same lock.

### Editing a person

- The confirmation names old and new values, and goes stale if either changes first.
- An owner's address is fixed, because offline recovery finds owners by it.
- Someone who signs in with a password uses the new address from then on.
- If anything but the name of a pending person changes, their invitation and unfinished setup end, because a code may have gone to the wrong address. They need a new invitation.
- Extending an account that had ended, or replacing a sponsor who was no longer active, ends every earlier sign-in, so that none comes back. Memberships keep their own ends.

## Turn the portal on

The chart does this. On a plain server:

1. Set `"portal": { "clientSecretFile": "/etc/sso/portal-secret", "issuerOrigin": "https://hydra-admin.internal:8444" }`. The origin is the issuer's public API on the private network. The secret has at least 32 characters.
2. Add an application with the client ID `admin`, no resources and no actions to the catalog. `admin` cannot be used in `clients`.
3. Put the same secret in the directory of client secrets under the name `admin`.
4. Run `operator register-applications` and the provisioning job, then restart the service.

Without the setting, the portal host answers nothing.

## The change API

The portal's pages send changes to `POST /api/v1/changes` as a `type` and a `request`. The types are `person.{invite,edit,reinvite,cancel_invitation,wipe,suspend,resume,remove,sign_out}`, `access.{give,end}`, `group.{create,rename,archive}`, `membership.{add,end}` and `grant.{add,end}`. `changes.ts` defines the fields of each. `POST /api/v1/changes/{id}/apply` makes a confirmed change. Opening `/changes/{id}` only shows it.

Both need the portal's session cookie, exact origin and CSRF token, so this is not an interface for scripts. Unknown fields are refused. `validUntil` must be sent, as null for access without an end, so that nobody gives that by accident.

## Not built yet

- Administration by script. Every change needs an owner's passkey in a browser.
- Names and reasons with invisible characters, such as the joiners in some Persian and Sinhala names. They are refused, because two names could then look the same.
