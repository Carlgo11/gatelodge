# Operator commands

A few things can only be done offline, by whoever may deploy the service. They run as the database role `iam_operator`, which the login service does not have.

**In Kubernetes use [`ssoctl`](ssoctl.md#commands).** It starts the operator, shows what will change, refuses another version and removes the operator again. This page is for doing the same without it.

| Command | With `ssoctl` | Effect |
|---|---|---|
| `init`, `rotate-bootstrap` | `owner init`, `owner rotate` | [Makes the first owner](../deployment/install.md#5-make-the-first-owner), or gives them a new code if they never finished |
| `add-owner` | `owner add` | [Adds another owner](../administration/people.md#more-owners) |
| `recover-owner` | `owner recover` | [Gives an owner new passkeys](../administration/people.md#an-owner-lost-their-passkeys) |
| `owner-passkeys [N]` | `owner passkeys` | Shows [how many passkeys an owner needs](../administration/people.md#ask-owners-for-more-than-one-passkey), or changes it. It shows what that means and asks, unless `--expect` is given |
| `plan-applications`, `apply-applications` | `app plan`, `app apply` | Shows or makes [what the settings change](../administration/applications.md#register-a-change) |
| `register-applications` | | Registers new applications, and applies changed limits, methods, nonce rules and claims only. A new one that does not fit is left out alone, and the command ends with an error |
| `disable-application ID`, `enable-application ID` | `app disable`, `app enable` | [Closes an application](../administration/applications.md#turn-an-application-off) at once, or lets it back in under the rules of the settings, with whatever sessions have not reached their limits. `enable-application admin` opens a portal that is disabled in the database. Enabling is refused while it accepts a sign-in method that is turned off |
| `remove-application ID --confirm=ID` | `app remove` | The first half of [removing one](../administration/applications.md#remove-an-application), only if its file says `state: removed`. The other half is at the issuer |
| `status` | `status --database` | Shows missing migrations, the owners as numbers, waiting and failed sign-outs, and the plan. Names no person |
| `retry-revocations` | `retry-revocations` | Queues [failed sign-outs](troubleshooting.md#sign-outs-are-not-delivered) at the issuer again |
| `distrust-restored` | part of `restore` | Ends all access that [a restored backup](backup-restore.md#restore) brought back. Asks for the login host, or takes it as `--confirm=HOST` |

## In Kubernetes

The operator is a pod that does nothing until you run a command in it. It ends after an hour. Always start a new one: a pod from before an upgrade does not know the new settings, and says nothing about it.

```sh
kubectl -n gatelodge delete job sso-operator --ignore-not-found
kubectl -n gatelodge create job sso-operator --from=cronjob/gatelodge-operator
kubectl -n gatelodge wait --for=jsonpath='{.status.ready}'=1 job/sso-operator
kubectl -n gatelodge exec -it job/sso-operator -- bun apps/iam/src/operator.ts COMMAND
kubectl -n gatelodge delete job sso-operator
```

The first line also ends a command that somebody else is running.

## For other programs

`owner-passkeys` and the commands from `plan-applications` to `status` also take `--json`. The last line of the output is then one JSON object with `version`, `command` and `result`: `done`, `nothing` if it already was so, or `refused` with a `message`. The form is in [operator-answers.ts](../../apps/iam/src/operator-answers.ts).

They exit with 0 for `done` and `nothing`, 1 if something was refused, and 2 if they were not used as described. `apply-applications` answers `refused` if it could change nothing it was asked to. If it changed some applications and not others, it answers `done` and exits with 1, and `changes` holds what is left. If the program fails, for example without a database, there is no JSON.

`plan-applications` also gives a `digest`. With `apply-applications --expect=DIGEST` only that plan is made. If anything else would change now, it is refused.

`owner-passkeys --json` gives `ownerPasskeys`: the number `needed`, how many owners are `active`, and how many of them have `fewer` than 1, 2, 3, 4 and 5. `owner-passkeys 2 --expect=NOW,FEWER` changes it without a question, if `needed` and the second of `fewer` are still these. With `--json` it needs `--expect`.

## With Docker Compose

`SSO_GENERATED` is the folder with the generated files, and `-p` the name of the site. For the [development site](../../CONTRIBUTING.md#set-up). If you gave it an `SSO_LOCAL_NAME`, put that in place of `local`, both times:

```sh
SSO_GENERATED="$PWD/deploy/dev/.generated/local" \
  docker compose -p sso-local -f deploy/dev/compose.yml run --rm operator COMMAND
```

## One-time codes

`init`, `rotate-bootstrap`, `add-owner` and `recover-owner` show a code that opens an owner's account. They refuse to run without a terminal, but from inside the cluster they cannot see where your end goes.

- **Never redirect or pipe the output** (`> file`, `| tee`), and do not record the terminal. The code would stay in the file. `ssoctl` refuses that, and so should you.
- **Always use `exec`.** Run as a pod of its own, the command would write the code to the cluster's logs.

The exit code says whether a code can exist:

| Exit code | Meaning |
|---|---|
| 0 | The code is on the screen |
| 2, 10 | Wrong use, or refused. Nothing was changed |
| 130 | Ctrl-C at a question. Nothing was changed |
| Any other | It may have been made. `recover-owner` gives a new one, and `rotate-bootstrap` does for the first owner |

## Without either

The program is `apps/iam/src/operator.ts`. It needs `SSO_CONFIG`, `SSO_OPERATOR_PASSWORD_FILE`, and `SSO_APPLICATIONS` for the catalog. See [programs](../ARCHITECTURE.md#programs). On a plain server, run the provisioning job after `register-applications`. The chart does that at every upgrade.
