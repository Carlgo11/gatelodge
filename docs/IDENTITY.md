# Accounts and sign-in

How accounts, credentials and sessions work inside. For everyday tasks, such as inviting someone or recovering an owner, see [people and access](administration/people.md).

## Bootstrap

The first owner cannot be invited by anyone, so an offline command creates them. No network endpoint can.

1. `operator init` asks for an address and a name, creates one pending owner and shows a one-use code. It works only on an empty database, and a stored marker keeps it from ever working again.
2. The owner opens `/enroll` on the login host and adds a passkey. The page then offers a spare.
3. *Finish* activates the owner and the installation. A passkey alone does not. Someone who leaves the page before that can open `/enroll` again in the same browser, until the 15 minutes of the setup are over or the browser is closed. After that, `operator rotate-bootstrap` ends the attempt and gives a new code.

The service and the database keep an owner recoverable. [More owners](administration/people.md#more-owners) come from the offline role only.

### How many passkeys an owner needs

One, unless the operator [asked for more](administration/people.md#ask-owners-for-more-than-one-passkey), up to five. The number is in the database, and only the offline role can change it. It holds for the first owner, for further ones and after a recovery.

The database enforces these rules against the login service too:

- An active owner always keeps one passkey.
- One owner stays who is active, has no end and has enough passkeys. Only then can another be suspended or removed, or go below the number.
- An owner who has fewer, because the number was raised, goes on signing in. They cannot revoke a passkey, and do not count as the owner who stays.
- Ending a suspension takes one passkey, not the number. A suspended owner could not add any.

A lost passkey still counts until somebody revokes it, because nobody can tell that it is lost.

## Passkeys

- Passkeys are discoverable and always verify the person, with a biometric or a PIN. Attestation is not requested, so nothing is claimed about the hardware. A synced passkey is no proof of a particular device.
- Whether a passkey *can be synced* is what the authenticator said when it was made, and the profile shows it. It says nothing about the hardware. The service cannot know whether two passkeys are independent: two in the same password manager are lost together, and whoever takes over that manager's account has both.
- A challenge has 32 random bytes and lasts two minutes. It is bound to its purpose, browser or session, person and target. It is spent before anything is verified, so every attempt needs a new one.
- Sign-in starts without a name. The credential ID finds the account, and the returned user handle must match it.
- A counter must grow, unless the authenticator always reports zero. The check is repeated under a lock, so of two parallel sign-ins with one counter value only one passes.
- Adding or revoking a passkey takes a new passkey check for exactly that, valid for five minutes. The last passkey cannot be revoked. Revoking one ends every session that rests on it.

## Passwords

Off by default, and then accepted only by applications that [list them](administration/branding.md#sign-in-methods). A password is weaker than a passkey, because both it and the code can be typed into a false page.

- A password and an authenticator app are one credential. It is stored only after the app has shown a valid code, so a password never exists alone.
- Passwords have 12 to 128 characters, at least 5 of them different. They cannot contain the part of the address before the `@` or a part of the name, if that has 4 characters or more. They are not compared with lists of leaked passwords.
- They are stored with Argon2id. Authenticator secrets are encrypted with AES-256-GCM and the key file. Back that file up separately from the database.
- Codes follow [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238): 6 digits, 30 seconds, one step of clock drift. Each works once.
- It can be set up only from an invitation. Changing it takes a wipe and a new invitation. Someone who also has a passkey can remove it on their profile.
- Every failure looks the same, and a password for an unknown address is hashed too. So neither the answer nor the time it takes tells whether an account exists.
- One visitor gets five tries a minute for an address. Someone on the same network address can use them up for that minute.
- Ten wrong codes after a correct password lock the credential until the account is wiped. Wrong passwords never lock it, so strangers cannot shut anyone out for good.
- A session from a password shows the person's applications. It cannot open the profile, change credentials, end other sessions or confirm an operation.
- Owners cannot have one. The database refuses it.

To turn passwords on, create a key with `openssl rand -base64 32` and set `"passwords": { "keyFile": "/etc/sso/password-key" }`. Then add `password` to an application's [`methods`](administration/applications.md#the-entry).

To turn them off, take `password` out of every application's `methods`, run `operator register-applications`, and only then remove the setting. [With the chart](deployment/upgrade.md#turn-passwords-off) these are two upgrades. That ends the sessions opened with a password. The service refuses to start while an application still lists a method that is off, or if the key file does not open the stored secrets.

## Sessions

There are two kinds, with limits of their own.

| | SSO session | Application session |
|---|---|---|
| Belongs to | One browser on the login host | One application, opened from an SSO session |
| Limits | `sessions` in the configuration. Default 8 hours, 30 minutes idle | The application's policy. Same defaults |
| Kept from going idle by | A verified passkey, or something pressed on the login site | The application reporting that a person used it |
| Never extended by | Page loads, reused sign-ins, silent requests, or anything an application sends | Policy checks, operations, or use of another application |

- **Every request** checks expiry, revocation, the account, its sponsor and the credential. The end of the account shortens every session. Session secrets are replaced at each sign-in and passkey check.
- **Ending is separate from going idle.** Signing out, suspension, removal, recovery and revoking a passkey end the application sessions at once, even if the SSO session went idle long ago. Such a session stays listed while an application is still open from it.
- **Signing in again** in the same browser renews the same person's SSO session. Open applications keep the evidence they were opened with. If someone else signs in, the previous person's session ends. A password after a passkey also ends the earlier session, so that it can never bring the passkey's evidence back.
- **A limit is not a new sign-in.** While the SSO session lives, an application whose session ended can open another without a prompt. Set `maxAuthenticationAgeMinutes` for the application to require a recent sign-in.

## Evidence

Every session refers to one stored authentication event. Nothing else can say how or when someone authenticated.

| Value | Meaning |
|---|---|
| `auth_time` | When the passkey, or the password and code, was verified. Reuse, activity and step-up never change it |
| `acr` | `urn:sso:assurance:passkey-verified` or `urn:sso:assurance:password-totp`. Says nothing about the device |
| `amr` | `pop` and `user` for a passkey. `pwd`, `otp` and `mfa` for a password and a code |

A sensitive change needs a new passkey check bound to exactly that change, called a **step-up**. The proof belongs to one session, lasts five minutes and is spent in the transaction that makes the change. It shows that the same person is present, not which computer they use, and is no independent second factor.
