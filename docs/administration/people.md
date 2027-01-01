# People and access

Everything here happens in the [portal](portal.md), and each change needs your passkey. A person is a random, permanent ID. An email address names the account and says where an invitation goes. It is unique among accounts that are not removed, never verified, and never used to merge or link accounts. Only plain ASCII addresses are accepted, so that no two look alike.

## Invite someone

Choose *People*, *Invite someone*. The service sends no email. It shows a code, and you pass it on together with the address of `/enroll` on the login host, through a channel you trust. **Whoever has the code can claim the account.**

- The code is 256 random bits, works once and lasts 15 minutes. Only its digest is stored. If it is lost or late, choose *New invitation* on the person's page.
- It opens a session that can only set up ways to sign in, for at most 15 minutes. It gives no access to applications.
- The person adds one or more ways to sign in and chooses *Finish*. Only that activates the account. Suggest a second passkey, in case they lose one.
- A new invitation, or canceling one, ends the earlier session and revokes whatever it had set up. A leaked code leaves no key behind.

A **member** has no end date unless you set one. A **guest** also has a sponsor, who must be an active member, and an end. Both are checked on every request, so a guest is blocked while the sponsor is suspended, and can go on afterwards. The guest gets no rights from the sponsor.

## Give access

Nobody has access to anything at first, not even owners.

- **Through a group**, for several people. Under *Groups*, create one, give it access, and add people. The invitation can name a group.
- **Directly**, for one person. On the person's page choose *Give access*.

Both can have a start and an end. A right inside an application also gives the right to open it. [Authorization](../AUTHORIZATION.md) has the rules. The [policies](policies.md) can ask for more. *Also needs* under an access says what, and is missing if the grant is enough. To take access away, end it on the page of the person or the group. The person's page shows every way they have it, because two groups can give the same. When it takes effect depends on [the application](../integrations/requirements.md#limits-of-clients-that-only-speak-oidc).

## When someone leaves or loses a key

| What happened | What to do | Effect |
|---|---|---|
| They lost one passkey | They sign in with a spare, add a replacement on their profile, and remove the lost one | Ends every session that rests on it |
| They lost every way to sign in, or someone else may have their account | Make sure who they are, then *Wipe sign-in methods* and pass on the new code | Revokes credentials, erases password secrets, ends sessions and memberships. They keep their ID. Add the memberships again deliberately. If they were suspended, that ends once they have set up again |
| They are away, or you are not sure | *Suspend* | Reversible. They keep their memberships and sign in again afterwards |
| They left | *Remove for good*, and close their accounts and keys inside the applications | Ends invitations, memberships, credentials and sessions. A new account with the same address is a different person |
| Their name has to go too | After the removal, *Erase name and address* | Cannot be undone. [What stays](../DATA.md#retention) |

There is no reset by email.

## More owners

Have at least two. Nobody can invite an owner, so run `ssoctl owner add`. It asks for an address and a name and gives a code. The new owner adds a passkey, chooses *Finish* and is then equal to the others. If the code runs out, `ssoctl owner recover` gives another one.

- Only the offline role can add an owner, so whoever takes over the portal or the login service cannot make one.
- It always makes a new account. To make an owner of someone who is already here, remove their account first, or use another address.
- To hand over ownership, add the new owner, wait until they have signed in, and have them remove the old one in the portal.
- Owners can suspend and remove each other. The last one who is set up cannot be suspended, removed or given an end. To replace a passkey, add the new one first. Nobody can remove their only one.

### Ask owners for more than one passkey

An owner needs one passkey. With only one, every loss takes [a recovery](#an-owner-lost-their-passkeys) on the server, so have a spare on another device or a security key. To make that a rule:

```sh
ssoctl owner passkeys
ssoctl owner passkeys 2
```

The first line shows the number and how many active owners have fewer. The second one shows what would change and asks. From 1 to 5 is possible, and the audit log keeps each change.

Raising it locks nobody out. Owners with fewer go on signing in and see a note on their profile. Until they have enough, they cannot remove a passkey, and nobody can suspend or remove another owner if no one else has enough. New and recovered owners cannot finish with fewer. You can lower it again at any time.

## An owner lost their passkeys

With one passkey left, sign in, add another if the page says so, and remove the lost one. With none, run `ssoctl owner recover`, or [without it](../operations/operator.md) the operator's `recover-owner`. An owner's account cannot be wiped in the portal.

1. If somebody else may have the keys, or the login service itself may be compromised, first stop the login service and the worker. Either could hold the lock that recovery needs, and the login service could add a passkey of its own during the new setup.

   ```sh
   kubectl -n gatelodge scale deployment/gatelodge-iam deployment/gatelodge-worker --replicas=0
   ```

2. Run `ssoctl owner recover`. It lists the owners, asks for an address, for a reason of at least 10 characters, and for the same address again as a confirmation. Then it ends the owner's sessions, passkeys, invitations and proofs, and shows a code.
3. If you stopped them, start both again with `--replicas=1`. The code lasts 15 minutes.
4. Open `/enroll` on the login host, enter the code, add a new passkey and choose *Finish*.
5. Sign in and review the owner's memberships, which stay, and the audit log.

Whoever has the operator's password can do this, so guard it like the owner's passkeys. Rehearse it.
