# Names, addresses and roles

The ID token tells an application who somebody is by their ID, and nothing else. For applications that cannot work with that, name what they get in [their entry](../administration/applications.md#the-entry):

```yaml
applications:
  grafana:
    # ... as before
    claims: { name: name, email: email, groups: roles }
    resources:
      - { kind: role, key: admin, label: Administrator }
      - { kind: role, key: editor, label: Editor }
    actions: { role: [hold] }
```

Then [register the change](../administration/applications.md#register-a-change). It applies from the next sign-in. On the left is the name of the claim in the token, and on the right where its value comes from:

| Source | Value | Name of the claim |
|---|---|---|
| `name` | The name an owner typed | Always `name` |
| `email` | The address an owner typed, together with `email_verified: false` | Always `email` |
| `roles` | The keys of the roles the person holds now, as a list | Any other, such as `groups` |

- Names of the protocol, such as `sub`, names that applications take for a user name, such as `preferred_username`, and `is_admin` are refused.
- `openid` stays the only scope, and a request cannot ask for more. The values are in the ID token only, and userinfo stays closed.
- People see under each application in their list what it gets. Owners see it on the application's *Configuration* and on the person's page.
- The audit log has the names of the claims and the IDs of the roles of each sign-in, never a name or an address.

**Never use a claim but `sub` to recognize a person.** Names are not unique, and an address can change or go to somebody else.

## Addresses

**Nobody proved that an address belongs to the person.** So `email_verified` is always `false`, and no setting changes that. An application that insists on a proved address cannot get one here.

Some applications connect a sign-in to an existing account with the same address, whatever `email_verified` says. Then whoever gets an address also gets the account of whoever had it before. So before you send addresses, look for that setting and turn it off:

| Application | Setting | Rests on |
|---|---|---|
| Grafana 13.4.1 | Off by default. Leave `oauth_allow_insecure_email_lookup` off | Tried with Hydra |
| Forgejo 17.0.5 | Asks for the local password by default. Never set `ACCOUNT_LINKING=auto` | Tried with Hydra |
| Paperless-ngx 3.6.3 | Off by default | Its source |
| Immich 4.0.1 | It always does, for accounts without an ID from sign-on. Connect or remove local accounts first | Its source |

When you invite somebody or change their address, the portal names the applications that get it. It also says if somebody who was removed had it. It cannot know that once they were erased, or if somebody gave up the address earlier.

## Roles

A role is a resource of kind `role`, with the action `hold`. You give it in the portal like any other access, to groups or to one person, with an end date if you like. An application learns that somebody is `admin`, and never which groups they are in.

- Each role is also decided by [the policies](../AUTHORIZATION.md#policies). Those of this project allow whoever holds it. **With policies of your own, add a file for the kind `role` first**, such as a copy of [role.yaml](../../policies/role.yaml). Without one nobody who holds a role can sign in to that application.
- A role that a policy refuses is left out. If the policy service gives no answer about one, the sign-in fails, because a missing role would look like one that was taken away.
- Somebody without a role gets an empty list, `[]`. Some applications keep the old roles if the claim is missing.
- An application can have 20 roles at most.

## Roles after they are taken away

**A claim says what was true at the last sign-in.** An application that copies roles keeps them until the person signs in there again, and its own session puts that off. A sign-in that was under way when you took the role away can still bring it, for up to 11 minutes. Keys made inside it, such as access tokens, last longer still. [How long](compatibility.md#how-long-access-lasts-after-you-take-it-away) differs.

So for anything sensitive, let the application ask the [check API](check-api.md) each time. If it cannot, shorten its session to the delay you accept. When you remove somebody, disable their account and delete their keys there too.

## Where the values stay

Hydra writes them into its database, readable, for each sign-in. The worker deletes them when the sign-in behind them has reached its longest time, and sooner if somebody is suspended, removed or signed out everywhere. That is at least 11 minutes after the sign-in, because Hydra stores them only when the browser returns. Backups of Hydra's database hold them for as long as you keep the backups.

An owner can erase a removed person only after Hydra has forgotten them, which takes about 15 minutes. If it takes longer, [see why deletions are not delivered](../operations/troubleshooting.md#sign-outs-are-not-delivered). What an application copied stays there.

If you restore the database of this service but not Hydra's, nothing here knows of people added since the backup. Their names stay at Hydra until you delete them there.

## Go back

Take `claims` out of the entry and register it again. New sign-ins send nothing from then on.
