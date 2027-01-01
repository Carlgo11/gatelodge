# Back up and restore

## Back up

Keep three things: both databases, the folder `secrets`, and your folder with the settings, the applications and what was generated. Keep the files of removed applications too, for as long as the oldest backup: only they close what it brings back. Encrypt the copies, because they hold names, addresses and password hashes.

[`ssoctl`](ssoctl.md) copies both databases into a new folder that only you can read. It needs `pg_dump` and `pg_restore`, at least as new as the server. They take the password from `~/.pgpass` or `PGPASSWORD`, never from the command.

```sh
ssoctl backup create ../backup-monday --server "host=db.example.com user=postgres sslmode=verify-full sslrootcert=db-ca.crt"
ssoctl backup verify ../backup-monday
```

- `backup.json` in it says when it was made, by which version, and what both files have to be. It also lets a restore recognize `hydra-system`, without holding it. It comes last, so a folder without it is not a backup.
- `backup verify` compares the files with it, then restores both for real, in a database in Docker that nobody can reach and that is removed afterwards. Do that before you rely on a backup. Without Docker the answer is `cannot tell`.
- **Whoever can change the folder can take over your database server**, because a restore runs what is in it with the highest rights. `backup.json` shows damage, not an attack: somebody who replaces a file can replace that too. Encrypt or sign the folder with what you use for your other backups.

By hand, and without `backup.json`, which the guided restore needs:

```sh
pg_dump "host=db.example.com user=postgres dbname=iam sslmode=verify-full sslrootcert=db-ca.crt" -Fc -f iam.dump
pg_dump "host=db.example.com user=postgres dbname=hydra sslmode=verify-full sslrootcert=db-ca.crt" -Fc -f hydra.dump
```

## Restore

A backup also brings back whatever was revoked after it was made: lost passkeys, people who left, signing keys. So nothing in it is trusted. Everyone needs a new invitation, and the owner recovers first. Groups, what they may do, applications and the audit log stay. Nobody is in a group any more, and access that was given to someone directly has ended too.

Use the chart you run now, also if the backup comes from an earlier version. The Secret `hydra-system` has to be the one from the time of the backup. Keep every other Secret as it is now, above all one you replaced after a leak.

```sh
ssoctl restore ../backup-monday --server "host=db.example.com user=postgres sslmode=verify-full sslrootcert=db-ca.crt"
```

`ssoctl restore` goes through [the steps below](#restore-by-hand) in their order. It runs only in a terminal.

- **Before it stops anything**, it refuses a changed file, a backup from a later version, another `hydra-system` and an installation of another version. Then you type the name of the database server, and it replaces both databases.
- **You run Helm, or let Argo CD do it.** It says when, and with what. Then it looks whether the migrations were made and whether everything runs.
- **It asks what only you know**, such as whether an application should be open, and lists at the end what is left to do in the portal.
- **If something fails, it stops there** and says whether people can reach the service, what to do and how to go on. If the service runs with what came back, it stops it again. It keeps how far it came in `restore.json`, beside the backup. Go on from the same folder. A load that was cut off is repeated from the start.
- **It marks both databases** with a comment when it has loaded them. So it notices if the installation uses others, or if something else was restored since, and begins nothing that would rest on them.
- On a new database server first run `roles.sql`. On a new cluster first create the Secrets.

It uses `pg_restore` and `psql`, and needs [these rights](ssoctl.md#rights-in-the-cluster) in the cluster, and the highest in the database.

## Restore by hand

1. **Stop everything that people or applications can reach.** If something applies the chart by itself, such as Argo CD or Flux, pause it first, or it starts everything again. Do not go on while any of these pods exists. Skip this step on a new cluster.

   ```sh
   kubectl -n gatelodge scale deployment/gatelodge-edge deployment/gatelodge-iam deployment/gatelodge-worker deployment/gatelodge-hydra --replicas=0
   kubectl -n gatelodge wait --for=delete pod -l 'app.kubernetes.io/component in (edge,iam,worker,hydra)' --timeout=120s
   ```

2. **Restore both databases** from the same backup. This replaces them. On a new database server first run `roles.sql`. If a database is still in use, step 1 is not done.

   ```sh
   pg_restore -d "host=db.example.com user=postgres dbname=postgres sslmode=verify-full sslrootcert=db-ca.crt" --clean --if-exists --create --exit-on-error iam.dump
   pg_restore -d "host=db.example.com user=postgres dbname=postgres sslmode=verify-full sslrootcert=db-ca.crt" --clean --if-exists --create --exit-on-error hydra.dump
   ```

3. **Migrate them** to the version of the chart, with everything still stopped. On a new cluster use `helm install`.

   ```sh
   helm upgrade gatelodge deploy/helm/gatelodge -n gatelodge -f ../installation/installation.yaml -f ../installation/applications/wiki.yaml --set stopped=true --wait
   ```

   With policies of your own, give their file too. If they are refused, `stopped` does not get past that. Add `--set policies.recovery=true` here and in step 6, and repair them later.

4. **End what came back.** Start [the operator](operator.md) and run `distrust-restored`. If it fails, nothing has changed. Do not go on without it. Then delete the job, `kubectl -n gatelodge delete job sso-operator`, because `ssoctl` starts one of the same name. Now correct the applications. The ones whose files say `state: removed` are closed already, whatever the backup says.
   - `ssoctl app apply` registers what the backup does not have.
   - `ssoctl app enable` for each one that was disabled in the backup and should be open, and `ssoctl app disable` for each that has to stay closed.
   - Without `ssoctl`, these are `apply-applications`, `enable-application ID` and `disable-application ID` in the operator. `plan-applications` lists what differs.
5. **Clean up the issuer** while nobody can reach it. This deletes the old signing keys. The issuer makes a new one when it needs it. The worker ends every sign-in the issuer remembers.

   ```sh
   kubectl -n gatelodge scale deployment/gatelodge-hydra deployment/gatelodge-worker --replicas=1
   kubectl -n gatelodge rollout status deployment/gatelodge-hydra --timeout=120s
   kubectl -n gatelodge exec deployment/gatelodge-hydra -c hydra -- hydra delete jwk hydra.openid.id-token --endpoint http://127.0.0.1:4445
   kubectl -n gatelodge exec deployment/gatelodge-hydra -c hydra -- hydra delete jwk hydra.jwt.access-token --endpoint http://127.0.0.1:4445
   ```

   Repeat this until it prints 0. If it does not within a minute, read the worker's log. Every sign-out is sent once more after eleven minutes, which this does not wait for.

   ```sh
   psql "host=db.example.com user=postgres dbname=iam sslmode=verify-full sslrootcert=db-ca.crt" -Atc "SELECT count(*) FROM iam.outbox WHERE delivered_at IS NULL AND (due_at <= now() OR attempts > 0)"
   ```

   Then end every application again that you had removed since the backup, with `ssoctl app remove CLIENT_ID`. Its file has to say `state: removed`. Without `ssoctl`, run the operator's `remove-application CLIENT_ID --confirm=CLIENT_ID` and delete the client at the issuer. The next step fails while the issuer has one that the settings do not know.

   ```sh
   kubectl -n gatelodge exec deployment/gatelodge-hydra -c hydra -- hydra list oauth2-clients --endpoint http://127.0.0.1:4445
   kubectl -n gatelodge exec deployment/gatelodge-hydra -c hydra -- hydra delete oauth2-client CLIENT_ID --endpoint http://127.0.0.1:4445
   ```

6. **Start everything**, then restart your applications, because they may still know the old signing key.

   ```sh
   helm upgrade gatelodge deploy/helm/gatelodge -n gatelodge -f ../installation/installation.yaml -f ../installation/applications/wiki.yaml --wait
   ```

7. **Recover the owner** with `ssoctl owner recover`. `ssoctl status --database` then says what is still wrong.
8. **Clean up in the portal** before you invite anyone:
   - Remove everyone who has left, owners too.
   - Remove and erase again whoever was erased since the backup. Their name is back. Keep a list of the account IDs you erase somewhere else, because the database cannot tell you.
   - Review what each group may do. Access that was taken from a group is back.
9. **Invite people again** and give them their access again: add them to their groups, or give it directly. A guest's code works only once their sponsor has finished.
