# Plain Helm and GitOps

For an installation without `ssoctl`, or one that Argo CD or Flux deploys. [What you need](install.md#what-you-need), the image, the certificates and the database are the same as in the [ordinary installation](install.md). Only this differs.

## Secrets

`create-secrets.sh` makes the same two files as `ssoctl secrets create`. It needs `bash` and `openssl`. Name the client IDs you already know. The portal is always included. Neither the script nor `create` replaces anything that exists.

```sh
deploy/helm/create-secrets.sh secrets wiki
kubectl -n gatelodge create -f secrets/secrets.yaml
psql "host=db.example.com user=postgres sslmode=verify-full sslrootcert=db-ca.crt" -f secrets/roles.sql
```

Keep them out of Git, or encrypt them with what your cluster uses for that.

## Settings

Put the [settings](install.md#2-write-the-settings) into one file, and each application into a file of its own. Give Helm all of them, each with its own `-f`:

```sh
helm install gatelodge deploy/helm/gatelodge -n gatelodge -f installation.yaml -f applications/wiki.yaml --wait
```

- **Give every command the files of all your applications.** Whatever a command leaves out is no longer in the settings.
- The order of the application files does not matter. If two have the same client ID, Helm mixes them, and the last one wins without a word. `ssoctl config validate` finds that, also in a pipeline.
- An editor can check a file against [application.schema.json](../../deploy/helm/gatelodge/application.schema.json).

[The first owner](install.md#5-make-the-first-owner) needs a terminal, so no pipeline can do that. Without `ssoctl`, run [the operator's](../operations/operator.md) `register-applications` and `init`.

## Argo CD and Flux

Both run [the check of the settings](upgrade.md#what-the-check-refuses) first, and leave everything as it is if it fails. This was tried once by hand with Argo CD 3.6 and Flux 2.10, for another login host and for own policies that were left out. An old list of applications and a whole installation were not tried with either. Things to know:

- They do not print the reason. Read it in [the log of the job](upgrade.md#what-the-check-refuses). Flux shows it in the `HelmRelease` if your own policies are missing.
- If you sync only some resources in Argo CD, no hook runs, and so no check. This is from its documentation, not tried.
- Argo CD can take a list of values files, and Flux one ConfigMap for each file. Neither notices a file that is missing from that list.
- After a change to the applications, somebody still has to run `ssoctl app apply`.
- Pause them before a [restore](../operations/backup-restore.md#restore), or they start everything again.
