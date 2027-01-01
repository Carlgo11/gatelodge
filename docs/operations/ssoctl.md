# `ssoctl`

A program for whoever installs and runs Gatelodge. It runs on your computer with your own rights, uses the `helm`, `kubectl` and PostgreSQL programs you have, and leaves nothing running in the cluster.

**Gatelodge is in early development, not audited and not ready for production.** There is no release yet, so [build it](../deployment/install.md#1-build-the-image-and-ssoctl) from a checkout. The commands of an ordinary installation are in [Install](../deployment/install.md) and [Upgrade](../deployment/upgrade.md). This page has the details.

A program you built yourself has the version `0.0.0`, like the chart in the checkout, and needs `--chart deploy/helm/gatelodge`. A released one knows its chart.

## Commands

`FOLDER` is the folder of the installation. Without it, the current one is used.

| Command | What it does | Needs |
|---|---|---|
| `init FOLDER` | Makes the folder, or what is missing in it. Changes no file. `--with-policies` adds a copy of the project's policies to start from | |
| `config show [FOLDER]` | Every setting and the file it comes from. `--all` adds those of the chart | `helm` |
| `config show --installed` | What the services were given | `kubectl` |
| `config validate [FOLDER]` | Checks the files, and names them in the order Helm needs | `helm` |
| `secrets create NEW_FOLDER [CLIENT_ID...]` | Makes every secret once: `secrets.yaml` for the cluster, `roles.sql` for the database | |
| `policy pack [FOLDER]` | Writes `policies/` as settings to `generated/policies.yaml`. Give `--name office_1` the first time | `helm` |
| `policy show [FOLDER]` | The version of your policies, and whether they are packed | `helm` |
| `policy test [FOLDER]` | Runs the tests in `policies/tests/` with the Cerbos of the chart | `helm`, `docker` |
| `branding pack [FOLDER]` | Writes `branding/logo.png`, `.webp` or `.svg`, and `logo-dark`, to `generated/branding.yaml`. At most 96 KB together | |
| `branding preview [FOLDER]` | Makes pages that [show your branding](../administration/branding.md#see-it-first), outside the folder | |
| `backup create NEW_FOLDER --server "..."` | [Copies both databases](backup-restore.md#back-up) into a new private folder, with a manifest | `pg_dump`, `pg_restore`, `kubectl` |
| `backup verify FOLDER` | Compares a backup with its manifest and restores it for a trial | `docker` |
| `restore FOLDER --server "..."` | [Restores a backup](backup-restore.md#restore) step by step, and goes on where it stopped | `pg_restore`, `psql`, `kubectl` |
| `preflight [FOLDER]` | [Checks everything](#preflight) before you install or upgrade | `helm`, `kubectl` |
| `owner init` | Makes the first owner and shows a [one-time code](#one-time-codes) | `kubectl` |
| `owner rotate` | Gives the first owner a new code if the setup was never finished | `kubectl` |
| `owner add` | Makes [another owner](../administration/people.md#more-owners) and shows their code, once the first one has finished the setup | `kubectl` |
| `owner recover` | Removes every key of an owner and shows [a new code](../administration/people.md#an-owner-lost-their-passkeys) | `kubectl` |
| `owner passkeys [NUMBER]` | How many passkeys [an owner needs](../administration/people.md#ask-owners-for-more-than-one-passkey), and how many active owners have fewer. With a number from 1 to 5 it changes that | `kubectl` |
| `app plan` | What is registered, and what the installed settings would change | `kubectl` |
| `app apply` | Makes that change | `kubectl` |
| `app disable CLIENT_ID`, `app enable CLIENT_ID` | Closes [an application](../administration/applications.md#turn-an-application-off) at once, or opens it again | `kubectl` |
| `app remove CLIENT_ID` | Ends an application [for good](../administration/applications.md#remove-an-application), in the database and at the issuer. Then prints the command that takes its client secret out of the cluster | `kubectl` |
| `app secret CLIENT_ID [NEW_FILE]` | Makes [a new client secret](../administration/applications.md#replace-a-client-secret) in a new private file, and says what to do with it. The cluster is not touched | |
| `policy ask` | Asks the running policy service [whether the right people get in](#ask-the-policy-service) | `kubectl` |
| `status` | [How the installation is](#status-and-diagnosis). `--database` also asks the database | `kubectl` |
| `diagnose` | [What is wrong](#status-and-diagnosis), the first cause first | `kubectl` |
| `retry-revocations` | Sends [sign-outs](troubleshooting.md#sign-outs-are-not-delivered) again that were given up | `kubectl` |

- `--profile staging` adds `profiles/staging.yaml` as the last file.
- `-n`, `--release` and `--context` choose the installation. Without them it is the release `gatelodge` in the namespace `gatelodge` of the current context. An empty `--context` is refused as wrong use.
- `--json` prints the result for a program. `restore` and the commands with `owner` do not have it.
- `policy pack` and `policy show` can do without Helm if you give them `--applications applications.json`, the catalog of the installation.

| Exit code | Meaning |
|---|---|
| 0 | Done, or everything is fine |
| 1 | Refused, or something is wrong |
| 2 | Wrong use |
| 3 | Cannot tell, because a right, a program or an answer is missing |
| 4 | Outcome unknown. The output says how to find out |
| 130 | Interrupted |

## The folder

```text
installation.yaml      ordinary settings of the chart
applications/          one file for each application
profiles/              only what differs
policies/, branding/   files you edit
generated/             made by ssoctl from those two. Never edited, but kept in Git
```

Helm merges the files in this order: `installation.yaml`, `applications`, `generated`, then one profile. Later wins, and lists are replaced whole. Outside a profile nothing may be given twice. Helm would take the last one without a word, so `config validate` refuses it.

`config show` hides values that look like a secret and says that it did. That is a guess and can miss one. Secrets do not belong in these files.

`secrets create` refuses to write into such a folder or into a Git work tree. Nobody can make the same values again, so keep the result where you keep other keys.

## Changing something

`app apply`, `app enable`, `app disable` and `retry-revocations` show what will change and ask. `--yes` skips the question. Without it they start nothing unless input and output are a terminal. `app remove` and `owner recover` always need a person who types the client ID or the address, so they have no `--yes`. `owner passkeys` with a number asks too, and has none either.

- **Only one at a time.** They and the other owner commands start the operator's job, `sso-operator`. A second one is refused, says who holds it, and ends nothing of the first.
- **Program, chart and image must have the same version.** Otherwise a change is refused. What only reads warns and goes on.
- **`app apply` makes only what it showed.** If the settings or the database changed during the question, it is refused. Run it again to see the new plan.
- **`Outcome unknown`** (4) means that the command did not say how it ended. The connection or the database was lost, it crashed, or you pressed Ctrl-C during the change. It may have happened. The output has the next step, and every command can be repeated. Only a refusal in the operator's own words, or one by the cluster before it began, is called one.
- **Ctrl-C works at any time.** Before the change it ends the command and nothing was changed. The answer of the cluster is waited for at most one minute.
- The job is removed at the end, also after Ctrl-C. If that fails, it ends by itself after 15 minutes. If the cluster does not even say whether there is a job, the output says that it may exist, and how to look.

## Status and diagnosis

```sh
ssoctl status
ssoctl status --database
ssoctl diagnose
```

They change nothing, and work while the login service and the policy service are down.

| `status` looks at | How |
|---|---|
| Services, the last upgrade | Deployments, pods and jobs |
| Certificates | The dates in the certificates themselves, and the names in the one for browsers. A warning comes when [it is late](#when-a-certificate-is-late) |
| Whether each service uses the newest one | What it wrote to its log when it loaded it. If the log no longer has that, the line says `Not proven` |
| Policies | What the policy service answered when the login service started. `policy ask` asks now |
| Applications that are off | Those whose file says `disabled`. With `--database` also those the operator turned off |
| Database, owners, sign-outs, applications | Only with `--database`, which starts a pod for up to 5 minutes. Otherwise `cannot tell` |

The pod for `--database`, `app plan` and `owner passkeys` without a number has a name of its own, so it never stands in the way of a recovery.

`diagnose` looks at the same things, at messages of the cluster, and at the last lines of whatever does not run. It puts what it finds in the order in which one thing follows from another, with the next step and a page to read. It recognizes known sentences only, and shows nothing else of a log, because logs can hold names and addresses. It tries no password: a service reads its own only when it starts, so a wrong one in a Secret shows only then. [`preflight`](#preflight) tries each one. What it could not see is listed at the end.

### When a certificate is late

- **cert-manager renews it:** when the date that cert-manager set for the renewal has passed, or when cert-manager says that it failed. If that date is not before the end of the certificate in the Secret, it is about another one. Then the share below counts, and the line says that the two do not fit. Until then there is nothing to do, however little is left. The chart's own CA lives ten years and is renewed two years before its end.
- **You renew it:** when 33% of the time or less is left, as in [the logs of the services](certificates.md#what-the-logs-say). The same holds if cert-manager has set no date, or if you have no right to see it.

A CA that lies beside a certificate changes only together with it. So there is also a warning if the CA would end before the next renewal of that certificate. `preflight` always goes by the 33%.

After a renewal `status` can say for a while that a service does not use the new one yet. [The services take it by themselves](certificates.md), nginx within some minutes and the others within the time you set. It says when you have to restart one.

### Ask the policy service

`policy ask` ends with one of these. The check during an upgrade says the same:

| The policies … | Exit code | Meaning |
|---|---|---|
| `answer as expected` | 0 | |
| `do what must hold, but refuse someone with a grant. That can be right` | 0, with a warning | The recovery policies do this, and so do policies that need more than a grant. If yours do not, nobody can open an application: deploy others |
| `do not answer as they should` | 1 | An owner can't open the portal, or someone without a grant gets in |

Without an answer the exit code is 3.

## Preflight

```sh
ssoctl preflight installation
```

Every check says `fine`, `wrong`, `warning` or `cannot tell`, and what it did not prove. Without a right or a program the answer is `cannot tell`, never `fine`. Warnings and the line about the backup do not change the exit code.

| Check | How |
|---|---|
| Files, settings, policies, logo | As in `config validate`, and compared with what is installed |
| Secrets | Every one the chart reads, with every entry. Only names and lengths are printed by `kubectl`, but it needs the right to read the values |
| Certificate for browsers | Names and dates. Its key is not fetched |
| DNS | From your computer. Visitors can get another answer |
| Kubernetes and cert-manager | Versions |
| Images | A pod starts each one |
| Database | A pod connects as each of the five roles with the rules the chart will have, and looks for rights they should not have |
| Network rules | Two pods connect, a rule stops them, and they connect again without it. This shows it for those two pods, not for every node |
| Version | An earlier chart than the installed one is `wrong`, because [going back](../deployment/upgrade.md#roll-back) takes more than an upgrade |
| Backup | Always `cannot tell` |

The pods run with the image of the installation and the restrictions of the chart's own. They get no access to the cluster, and each container of the database check only the password of its role. They are removed afterwards. If that fails, they end after five minutes.

## One-time codes

`owner init`, `owner rotate`, `owner add` and `owner recover` print a code that opens an owner's account.

- They run only if both ends are a terminal. With `> file` or `| tee` nothing is started and no code is made. They cannot notice a program that records the terminal.
- Names and addresses are asked for in the terminal. They are never arguments, which other people on the computer could see.
- The operator's job holds the operator's password for the database. Your name in the cluster, and your user and computer, are written to the job for whoever is refused meanwhile.
- After a lost connection the command in the cluster goes on. The answer is then `Outcome unknown` with the next step, because the code may exist although you never saw it. The same holds if the database is lost, or if you press Ctrl-C after the last question.

[What holds for every change](#changing-something) holds for them too.

## Rights in the cluster

The program has the rights of your `kubectl` and adds none.

The commands with `owner` and `app`, `policy ask` and `retry-revocations` need these in the namespace:

```yaml
- { apiGroups: [batch], resources: [cronjobs], verbs: [get] }
- { apiGroups: [batch], resources: [jobs], verbs: [create, get, delete] }
- { apiGroups: [""], resources: [pods], verbs: [get, list] }
- { apiGroups: [""], resources: [pods/exec], verbs: [create] }
```

`preflight` needs these:

```yaml
- { apiGroups: [batch], resources: [jobs], verbs: [create, get, delete] }
- { apiGroups: [""], resources: [pods], verbs: [get, list] }
- { apiGroups: [""], resources: [pods/exec], verbs: [create] }
- { apiGroups: [""], resources: [configmaps, secrets], verbs: [get] }
- { apiGroups: [networking.k8s.io], resources: [networkpolicies], verbs: [create, delete] }
```

`status` and `diagnose` need these. With `--database` the first list too:

```yaml
- { apiGroups: [apps], resources: [deployments], verbs: [list] }
- { apiGroups: [batch], resources: [jobs], verbs: [list] }
- { apiGroups: [""], resources: [pods, events], verbs: [get, list] }
- { apiGroups: [""], resources: [pods/log, configmaps, secrets, services], verbs: [get] }
- { apiGroups: [cert-manager.io], resources: [certificates], verbs: [list] }
```

`status` asks `kubectl` only for the certificate in each Secret and never sees a private key. But Kubernetes knows no right for a part of a Secret, so **whoever has this right can read the keys and passwords too**. Without `get` on secrets, everything else works, and the certificates are `cannot tell`.

`restore` needs both lists above, of the commands with `owner` and of `status`, and these. `backup create` uses `get` on deployments, configmaps and secrets. Without them it makes the backup and warns, because a restore then can't compare the version or the key:

```yaml
- { apiGroups: [apps], resources: [deployments], verbs: [get] }
- { apiGroups: [apps], resources: [deployments/scale], verbs: [get, patch] }
```

`app remove` runs a command in the issuer's container. Whoever may do that has the whole administration of the issuer.

`app secret` needs nothing in the cluster. It warns if others can write in the folder of the new file, because they could replace it. `config show --installed` needs `get` on configmaps.

**None of these is a small role.** Whoever may create jobs or run commands in pods in the namespace can start one that reads all its Secrets, and with them take over every account. Give them only to people who may install the service.

## Where it is safe to start

It takes nothing from the folder it is started in: no `.env`, no settings of Bun, and no `helm` or `kubectl` that happens to lie there. It does not start while `NODE_TLS_REJECT_UNAUTHORIZED` turns off the check of certificates. Text from files, from the cluster and from the programs it uses cannot move the cursor or forge a line. A name from the cluster is used in a command only if Kubernetes would take it as a name, so none can act as an option of `kubectl`. If the operator fails, only the end of its message is shown, without mail addresses. **There is one exception:** during the commands that show a code, the terminal gets what the operator's pod prints, unfiltered. So they trust the image of your installation.

It trusts your environment. Whoever controls your `PATH`, your kubeconfig or variables of Bun such as `BUN_OPTIONS` controls what it does.

## Check a download

A release has one file for each system and `SHA256SUMS`. [Check where it was built](../deployment/install.md#check-a-release). Without the GitHub command line, you can compare the checksum. That finds a broken download. It does not find a file that somebody replaced together with its checksum:

```sh
sha256sum --check --ignore-missing SHA256SUMS
```

Neither shows that the code is good. Then make it a program:

```sh
chmod +x ssoctl-linux-x64
```

- **macOS** warns that it cannot check the developer, because the file is not registered with Apple. Check the download as above first. Then allow this one file with `xattr -d com.apple.quarantine ssoctl-darwin-arm64`. Do not turn the check off for everything. Use `shasum -a 256` in place of `sha256sum`.
- **Alpine Linux** and others without glibc cannot run it. Use the image.
- The files for macOS and for ARM are built, but nobody has recorded running them yet.

## In the image

The image of the installation has the same commands:

```sh
docker run --rm --network none --user "$(id -u)" -v "$PWD/installation:/installation" -v "$PWD/applications.json:/applications.json:ro" "$image" apps/ssoctl/src/main.ts policy pack /installation --name office_1 --applications /applications.json
```

It has neither `helm`, `kubectl`, `docker` nor the programs of PostgreSQL. What needs them answers `cannot tell`.
