# Install on Kubernetes

**Gatelodge is in early development, not independently audited and not ready to protect real accounts.** Use this to try it with accounts you can afford to lose.

This is the ordinary way, with the program [`ssoctl`](../operations/ssoctl.md). If Argo CD, Flux or a script of your own runs Helm, read this page too, and then [plain Helm and GitOps](gitops.md).

It was tried with Kubernetes 1.37 (k3s), Helm 4.3, cert-manager 1.22 and PostgreSQL 18. Other versions are untested, and Kubernetes before 1.29 is refused.

## What you need

- **A cluster that enforces NetworkPolicies.** Without that, any pod can reach the private services, and only the certificates protect them.
- **[cert-manager](https://cert-manager.io/docs/installation/)**, or your own [certificates](../operations/certificates.md#without-cert-manager).
- **A PostgreSQL server for this installation only**, version 17 or newer, outside the chart. It needs a TLS certificate for the name you connect to. Let only the namespace of this installation reach it. The chart cannot shield it.
- **Three host names**, such as `issuer.example.com`, `id.example.com` and `admin.example.com`, and one certificate that browsers trust for all of them. Choose with care: passkeys belong to the login host and do not follow you to another one. No other site may sit below it.
- **A free port 443** on the address the cluster gives out. In k3s, Traefik has it. Install k3s with `--disable traefik`, or put the service [behind it](#behind-another-proxy).
- **A registry** your cluster can read.
- `kubectl`, `helm`, `psql`, `openssl`, `docker`, `git` and [Bun](https://bun.sh) 1.5.0 on your computer.

Give the installation a namespace of its own. Whoever can start pods, read Secrets or request certificates there controls every account.

## 1. Build the image and `ssoctl`

There is no release yet, so build both from a checkout of this repository. All commands on this page run in that checkout and put your own files beside it.

```sh
docker build -t registry.example.com/gatelodge:dev .
docker push registry.example.com/gatelodge:dev
```

`docker push` ends with `digest: sha256:...`. Note it, because the chart accepts nothing else.

```sh
bun install --frozen-lockfile
bun scripts/build-ssoctl.ts release --only=linux-x64
alias ssoctl="$PWD/release/ssoctl-linux-x64"
```

Once there is a release, [check it](#check-a-release) instead of building.

## 2. Write the settings

```sh
ssoctl init ../installation
```

This makes [a folder](../operations/ssoctl.md#the-folder), best kept in Git. Fill in its `installation.yaml`:

```yaml
image:
  repository: registry.example.com/gatelodge
  digest: sha256:...
hosts:
  issuer: issuer.example.com
  login: id.example.com
  admin: admin.example.com
database:
  host: db.example.com
  caSecret: database-ca
  # Where that name leads. Nothing else is reachable.
  peers: [{ ipBlock: { cidr: 192.0.2.10/32 } }]
  # For a database in this cluster name its pods, because the address of a Service does not work here:
  # peers:
  #   - namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: database } }
  #     podSelector: { matchLabels: { app: postgres } }
edge:
  tlsSecret: public-tls
```

All settings are in [values.yaml](../../deploy/helm/gatelodge/values.yaml). Unknown ones are refused. Applications can wait until the service runs.

```sh
ssoctl config validate ../installation --chart deploy/helm/gatelodge
```

## 3. Prepare the cluster and the database

1. **Make the secrets**, once. They go into a new folder outside of any Git work tree.

   ```sh
   ssoctl secrets create ../secrets
   kubectl create namespace gatelodge
   kubectl label namespace gatelodge pod-security.kubernetes.io/enforce=restricted
   kubectl -n gatelodge create -f ../secrets/secrets.yaml
   ```

2. **Prepare the database** as a superuser. This creates the roles and databases with the passwords from step 1. It also closes the databases `postgres` and `template1` to other roles. `db-ca.crt` is the CA of the server's certificate.

   ```sh
   psql "host=db.example.com user=postgres sslmode=verify-full sslrootcert=db-ca.crt" -f ../secrets/roles.sql
   ```

   Then move the folder `secrets` to where you keep other keys. Without it a backup of the database is of little use.

3. **Add the certificates**: the CA of the database, and the certificate for browsers.

   ```sh
   kubectl -n gatelodge create secret generic database-ca --from-file=ca.crt=db-ca.crt
   kubectl -n gatelodge create secret tls public-tls --cert=public.crt --key=public.key
   ```

## 4. Check and install

```sh
ssoctl preflight ../installation --chart deploy/helm/gatelodge
```

[It checks](../operations/ssoctl.md#preflight) the Secrets, the certificate, the images, the database and the network rules from inside the cluster. Correct whatever is `wrong`. Unknown host names are only a warning now.

```sh
helm install gatelodge deploy/helm/gatelodge -n gatelodge -f ../installation/installation.yaml --wait
kubectl -n gatelodge get service gatelodge-edge
```

Point the three host names at the address of the edge. If it has none, something else has port 443. Helm reports success all the same. For any other problem see [troubleshooting](../operations/troubleshooting.md#an-installation-or-upgrade-fails).

## 5. Make the first owner

Register the portal, which is an application too:

```sh
ssoctl app apply
```

Then make the owner. The code it shows opens the owner's account, so do not record the terminal.

```sh
ssoctl owner init
```

Without `ssoctl`, run `register-applications` and then `init` [in the operator](../operations/operator.md#in-kubernetes).

Open `https://id.example.com/enroll`, enter the code and add a passkey. Add a spare on another device or a security key too, because without one a lost passkey takes [a recovery](../administration/people.md#an-owner-lost-their-passkeys). Choose *Finish*, then sign in at `https://admin.example.com`.

`ssoctl status --database` then says what is fine and what is not.

## Next

- [Connect your first application](../getting-started/first-application.md)
- [Invite people and give access](../administration/people.md)
- [Set up backups](../operations/backup-restore.md), and watch the logs for [certificates that expire or are refused](../operations/certificates.md#what-the-logs-say)

## Behind another proxy

Attempt limits count by visitor address. The edge ends TLS itself and by default believes only the connection. If something in front of it replaces that address, all visitors share one limit. Tell the edge how the address is passed on and exactly who may say so:

```yaml
edge:
  service: { type: ClusterIP }
  visitorAddress:
    from: proxy-protocol # or x-forwarded-for, if the proxy opens its own TLS connection to the edge
    trustedCidrs: [192.0.2.20/32]
```

With `proxy-protocol` the edge accepts nothing else, so every connection has to come through that proxy.

## Check a release

GitHub signs where the image, the chart and `ssoctl` were built. The [GitHub command line](https://cli.github.com) checks that:

```sh
from="--repo OWNER/gatelodge --source-ref refs/tags/v0.3.0 --signer-workflow OWNER/gatelodge/.github/workflows"
gh attestation verify oci://ghcr.io/OWNER/gatelodge@sha256:... $from/release.yml
gh attestation verify oci://ghcr.io/OWNER/charts/gatelodge@sha256:... $from/release.yml
gh attestation verify ssoctl-linux-x64 $from/release.yml
gh attestation verify compose.yml $from/release-evaluation.yml
```

Give all three options. With `--repo` alone, a file from any workflow of that repository passes. Together they show that this workflow made exactly this file, from this tag of that repository. They do not show that the code is good, or who may set tags there. The demo image is signed like `compose.yml`.

**No release has been made yet**, so nobody has run these commands on a real one. [More about the program](../operations/ssoctl.md#check-a-download).

## Known limits

- One login service, so a short interruption at every upgrade and whenever its node fails.
- IPv4 only between the services.
- `ssoctl app apply` is a separate step after each change to the applications.
- An application outside the cluster cannot reach port 8447, for [live checks](../integrations/check-api.md), without a Service of your own.

## Remove

```sh
helm uninstall gatelodge -n gatelodge
kubectl delete namespace gatelodge
```

The first command keeps the Secrets, so that you can install again with the same database. The second one deletes them. The databases stay until you drop them.
