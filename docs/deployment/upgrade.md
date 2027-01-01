# Upgrade and roll back

There is only one login service, because it counts sign-in attempts in memory. It stops before the new one starts, so nobody can sign in for some seconds. Sessions and passkeys stay.

## Upgrade

1. **[Back up](../operations/backup-restore.md#back-up)** with `ssoctl backup create`, and try the copy with `ssoctl backup verify`.
2. **Get the new version**, if there is one: update the checkout, [build](install.md#1-build-the-image-and-ssoctl) the image and `ssoctl` again, and write the new digest into `installation.yaml`. Program, chart and image belong together. For a change of settings only, skip this.
3. **Check.** `config validate` also prints the files in the order Helm needs.

   ```sh
   ssoctl config validate ../installation --chart deploy/helm/gatelodge
   ssoctl preflight ../installation --chart deploy/helm/gatelodge
   ```

4. **Upgrade**, with every file it printed:

   ```sh
   helm upgrade gatelodge deploy/helm/gatelodge -n gatelodge -f ../installation/installation.yaml -f ../installation/applications/wiki.yaml --wait
   ```

5. If you changed an application, run `ssoctl app apply`, which [registers it](../administration/applications.md#register-a-change).
6. **Look**: `ssoctl status --database`. If something is wrong, `ssoctl diagnose` begins with the cause.

### If it stops halfway

An upgrade goes through these steps, and the state depends on where it stopped:

| Step | If it fails here |
|---|---|
| Check of the settings and [your policies](../administration/policies.md) | Nothing has changed |
| Hydra's migrations, only if its version changed | The old version keeps running, but Hydra's tables may be partly changed |
| Migrations of the login service | They are all made or none. The old version keeps running, but the old Hydra already on the tables of the new one, if its version changed |
| The new version replaces the old one | **Finish the upgrade.** See below |
| Provisioning, which tells the issuer about the applications | The new version runs. [Correct the cause](../operations/troubleshooting.md#an-installation-or-upgrade-fails) and upgrade again |

**So either migration can leave the old version on new tables.** Hydra's changes can only be undone with the backup from before the upgrade. That is why the backup comes first.

**Once the login service's own migrations are made, there is no safe pause.** The earlier login service and worker go on running, but they may refuse to start again, with `The database role has more rights than the service may hold`. A pod that restarts or a node that is drained then ends sign-in for everyone. So run the same upgrade again until it is through. If you cannot, undo the login service's migrations as [their comments say](#roll-back).

## What the check refuses

A job compares the new settings with the installed ones. It has no network, no secret and no rights in the cluster. If something is wrong, Helm prints the setting and the reason, and everything goes on as before. Correct it and upgrade again. If Helm prints no reason, your own policies were refused first, for example because they name an application that is missing. The log of the job always has the reason:

```sh
kubectl -n gatelodge logs -l app.kubernetes.io/component=policy-check --all-containers --ignore-errors --tail=-1
```

| Refused | What to do |
|---|---|
| Settings the login service would not start with, such as a `launch` address on a host that is in none of the callbacks | Correct them |
| An application that `register-applications` would refuse whatever is registered, such as a resource without actions | Correct it |
| An application with `serviceIdentity: metrics-reader` | Give it another name. This one reads [the metrics](../operations/metrics.md) |
| Another login or issuer host | [See below](#change-a-host) |
| `applications` as a list | Write a map, with the client ID as [the name of each entry](../administration/applications.md#the-entry). Earlier versions of the chart read a list |
| An application is missing | Add its file. To remove it, keep the file with [`state: removed`](../administration/applications.md#remove-an-application). Helm drops a whole list without a word when a file with a map follows it |
| The file of a removed application is missing | Put it back, or [name the application in `confirmForget`](../administration/applications.md#remove-an-application) |
| A removed application is back | [Say so](../administration/applications.md#remove-an-application), or give the new one another client ID. This is refused in an emergency too |
| Your own policies are missing | [Give them again](../administration/policies.md#deploy-them) |
| Passwords are turned off while an installed application accepts them | [Turn them off in this order](#turn-passwords-off) |
| A logo that is no SVG, PNG or WebP image, or larger than 96 KB, both logos counted together | Replace it. See [branding](../administration/branding.md#logos-with-helm) |

**In an emergency** the check of the settings does not stand in the way. With [`policies.recovery`](../administration/policies.md#when-policies-lock-everyone-out) or [`stopped`](../operations/backup-restore.md#restore) it refuses only what keeps the login service from starting, another host, and a removed application that comes back. The rest is printed as a warning. The logo is left out meanwhile. An old list is still refused, because nothing can be read from it.

Only `policies.recovery` gets past broken policy files of your own, because it replaces them. With `stopped` alone they are still checked and refused. Give both if you need both.

**What it cannot see:**
- In an emergency a missing application is only a warning, also a removed one. Read it then, because later upgrades no longer notice. Nobody can sign in to that application until its file is back.
- Whether an application that is turned on again has its new rules. It always warns, and you [keep the order](../administration/applications.md#turn-an-application-off).
- A changed name, resource or action of a registered application. `register-applications` refuses that later, and [`apply-applications`](../administration/applications.md#register-a-change) makes the change.
- What the operator disabled or removed. Neither stops an upgrade, and no upgrade opens such an application again.
- Anything, if it does not run: `helm rollback`, `--no-hooks` and [a partial sync in Argo CD](gitops.md#argo-cd-and-flux) skip it.
- Secrets, the database, the certificate for browsers and DNS. If one of them is wrong, the new login service does not start, and the old one has stopped. `ssoctl preflight` looks at them.

## Turn passwords off

1. Take `password` out of the `methods` of every application, and upgrade.
2. Run `ssoctl app apply`. This writes it to the database, and ends the sessions that were opened with a password.
3. Only then set `passwords.enabled: false`, and upgrade again.

The login service reads the methods from the database, which the check cannot see. If step 2 is missing, the login service keeps every application closed that still accepts passwords, and names them in its log at the start. The others and the portal go on. Then run step 2, and restart it:

```sh
kubectl -n gatelodge rollout restart deployment/gatelodge-iam
```

The check always prints a warning in step 3, also when all is well.

## Change a host

**This does lasting harm.** Passkeys belong to the login host. With another one, every passkey is useless, those of the owners too. You would have to recover the owner and invite everyone again. With another issuer host, nobody can sign in to an application until its issuer address is changed. If you mean it, name the new host, and take the line out again after the upgrade:

```yaml
hosts:
  login: login.example.com
  confirmChange: [login.example.com]
```

## Roll back

For policies alone there is [a better way](../administration/policies.md#go-back-or-drop-them). `helm rollback` brings back the earlier programs, not the earlier database. An earlier service or worker refuses to start if its database role has a right it does not know. So first look at each file in [migrations/iam](../../migrations/iam) that the earlier version lacks. If its comment names statements for going back, run those as `iam_migrate`. For `0017_retention.sql`, for example:

```sql
REVOKE SELECT (applied_at, expires_at), DELETE ON iam.changes FROM iam_worker;
DROP TRIGGER guard_age ON iam.changes; DROP FUNCTION iam.refuse_early_deletion();
DROP FUNCTION iam.change_is_old(timestamptz, timestamptz);
```

```sh
helm history gatelodge -n gatelodge
helm rollback gatelodge 1 -n gatelodge --wait
```

**Before you go back past `0024_removal.sql`**, be sure that no application is `state: removed`. An earlier version does not know the state, and its chart refuses it. As long as the migration stays, the database refuses to enable a removed application, whichever version asks. Once you undo it, nothing does.

**`0025_owner_passkeys.sql` can stay** when you go back. An earlier service runs with it, and asks owners for two passkeys at their next setup. **If you asked for 3 or more, first run `ssoctl owner passkeys 2`**, or no owner can finish setting up or recovering there. An earlier version has no such command. If you are back already, run `UPDATE iam.installation SET owner_passkeys = 2` as `iam_operator`. If you undo it anyway, owners with one passkey go on, but no longer count as [the owner who stays](../IDENTITY.md#how-many-passkeys-an-owner-needs). So first run `ssoctl owner passkeys 2` and have each of them add one.

**`0026_policy_history.sql` has to be undone** when you go back. It drops only the list of earlier policy versions.

**`0027_claims.sql` can stay** when you go back. An earlier service sends no claims, so applications that need them stop working. Its worker does not know how to delete names at Hydra one sign-in at a time, and marks that work as failed. After you go forward again, `operator retry-revocations` does it. If you stay back, *Sign out everywhere* on a person's page deletes what Hydra has of them. The policies of this project have a new version with the kind `role`, which the earlier chart replaces with its own.

**`0028_dates.sql` can stay** when you go back. Its counters are larger, so programs that were connected before it fail until they restart. The upgrade restarts them, and for that moment sign-ins can fail.

**`0029_challenges.sql` has to be undone** when you go back. First remove `challenge` from every application and register that.

The database still lists that migration as applied, so an upgrade with the earlier version is refused, and one with the later version does not repeat it. Before you go forward again, run the whole migration file by hand as `iam_migrate`. If Hydra itself changed version, only the backup from before the upgrade brings it back.
