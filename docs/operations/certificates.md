# Certificates and signing keys

| Certificate | Secret | Used by | Renewed by |
|---|---|---|---|
| For browsers | The one `edge.tlsSecret` names, such as `public-tls` | The edge | You, or what you set up for it |
| CA of the database | The one `database.caSecret` names, such as `database-ca` | Whatever connects to the database | You |
| Private CA of this installation | `gatelodge-ca-tls` | Every service, to check the others | cert-manager. 10 years, two years before the end |
| One for each service, and one for each application | `gatelodge-…-tls` | [The table below](#without-cert-manager) says which | cert-manager. One year, six months before the end |

**A renewed certificate is used without your help.** Kubernetes takes one or two minutes to bring a changed Secret into the pods. Then:

| Part | What it does with new files |
|---|---|
| nginx: the edge, and the proxies in front of the login service, Hydra and Cerbos | Loads them within seconds, without a restart. Open requests are finished |
| Login service, worker | End themselves at a random time within 30 minutes, and Kubernetes starts them again. At once if the private CA has another key, because the other services refuse them until then |
| Hydra | Reads the CA of the database for each new connection |
| Cerbos, jobs | Nothing. Cerbos has no certificate of its own, and a job reads the files when it starts |

There is one login service, so nobody can sign in and applications get no decisions for some seconds while it starts again. To choose the moment yourself, set `certificates.renewal.restart: false`, and [restart it](#restart-by-hand) after each renewal. `withinMinutes` changes the 30 minutes.

**A broken file never replaces a working one.** New files must be readable, belong together, be valid now, have the right names and be signed by the CA that comes with them. Keys must be RSA with at least 2048 bits, P-256, P-384, P-521 or Ed25519. The login service and the worker also try to reach the database before they end, and wait if it does not answer. Only a private CA with another key does not wait. Whatever fails, the old files stay in use until they expire, and the log says why.

## Look at the dates

What is in the Secrets, the one for browsers included. The first date is when it was issued:

```sh
for secret in $(kubectl -n gatelodge get secrets --field-selector type=kubernetes.io/tls -o name); do
  echo "$secret $(kubectl -n gatelodge get "$secret" -o jsonpath='{.data.tls\.crt}' | base64 -d | openssl x509 -noout -startdate -enddate | tr '\n' ' ')"
done
kubectl -n gatelodge get secret database-ca -o jsonpath='{.data.ca\.crt}' | base64 -d | openssl x509 -noout -enddate
```

When the login service and the worker started. One that started before its certificate was issued still uses an older one:

```sh
kubectl -n gatelodge get pods -l 'app.kubernetes.io/component in (iam,worker)' -o custom-columns='NAME:.metadata.name,STARTED:.status.containerStatuses[*].state.running.startedAt'
```

What browsers really get now:

```sh
openssl s_client -connect id.example.com:443 -servername id.example.com </dev/null 2>/dev/null | openssl x509 -noout -startdate -enddate
```

## Renew one certificate now

For one that cert-manager looks after, such as `gatelodge-iam`. `kubectl -n gatelodge get certificates` lists them, and which Secret each one is in. This needs only `kubectl`:

```sh
now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
kubectl -n gatelodge patch certificate gatelodge-iam --subresource=status --type=merge \
  -p '{"status":{"conditions":[{"type":"Issuing","status":"True","reason":"ManuallyTriggered","message":"Renewed by hand","lastTransitionTime":"'"$now"'"}]}}'
```

With cert-manager's own program `cmctl`, if you have it, `cmctl renew gatelodge-iam -n gatelodge` does the same. Do not delete the Secret instead: a pod that starts before there is a new one has to wait for it.

1. **The new certificate is in the Secret within seconds.** [Look at its dates](#look-at-the-dates). If they stay, `kubectl -n gatelodge describe certificate gatelodge-iam` says why.
2. **The pods get it one or two minutes later.** nginx uses it within seconds. The login service and the worker start again within 30 minutes, or at once if you [restart them](#restart-by-hand) after those two minutes.
3. **It is in use** once [the log](#what-the-logs-say) says `certificate.loaded` for nginx, and for the login service and the worker once their start is later than the date it was issued.

The old certificate is valid until it expires. If its key may have leaked, or to replace `gatelodge-ca`, follow [Replace a leaked certificate](#replace-a-leaked-certificate) instead.

## What the logs say

Each service writes a line of JSON about its certificates:

```sh
kubectl -n gatelodge logs -l app.kubernetes.io/instance=gatelodge --all-containers --prefix --tail=-1 --max-log-requests=30 | grep '"certificate\.'
```

| `event` | Meaning |
|---|---|
| `certificate.loaded` | In use from now on, until `expiresAt` |
| `certificate.expiring` | 33% of its time or less is left. Said once a day. The renewal did not happen, or its files were refused |
| `certificate.rejected` | New files cannot be used, and the old ones stay. Said at once, and then every hour |
| `certificate.restarting` | The login service or the worker ends itself for new files |

`file` is `public` for the certificate for browsers, `service` for that of a proxy, `client` for what a service shows to others, `service-ca` for the private CA and `database-ca` for the CA of the database. If there are several of those, the date is that of the one that lasts longest. After `certificate.rejected`, `reason` says what to repair:

| `reason` | Repair |
|---|---|
| `unreadable` | A file is missing, empty or cut off, or `ca.crt` of a service is not exactly one CA |
| `pair` | The key belongs to another certificate |
| `dates` | It has expired or is not valid yet. In the second case it is used once it is |
| `names` | A host name is missing, or it is the certificate of another service |
| `chain` | The CA beside it did not sign it, an intermediate certificate is the wrong one, or it is for another purpose. For `database-ca`: the server has a certificate from another CA |
| `configuration` | The key is too short or of a kind that does not work here, nginx refused the files or did not get them to work, or there was no room to copy them |

**If nginx has no usable files when its pod starts, it does not start.** The pod shows `CrashLoopBackOff`, and the last line of its log says which certificate is wrong and why. Once the Secret is right, Kubernetes starts it within five minutes. Delete the pod if you do not want to wait.

nginx looks for new files in a small program beside it. If that stops, Kubernetes notices within about three minutes and starts the container again, with the last good files.

## Restart by hand

After you change a password or another Secret, or if you turned the restart off:

```sh
kubectl -n gatelodge rollout restart deployment -l app.kubernetes.io/instance=gatelodge
```

Applications with [live checks](../integrations/check-api.md) have to read their own certificate again too. Nothing in this installation can do that for them.

To replace the certificate for browsers by hand:

```sh
kubectl -n gatelodge create secret tls public-tls --cert=public.crt --key=public.key --dry-run=client -o yaml | kubectl -n gatelodge apply -f -
```

## Replace a leaked certificate

There is no list of revoked certificates. If a private key of a workload or an application may have leaked, replace the private CA, and with it every certificate. Do not wait for the services to notice: until the last one has restarted, the leaked certificate still works somewhere. Meanwhile the services refuse each other, and nobody can sign in.

```sh
others=$(kubectl -n gatelodge get certificates -l app.kubernetes.io/instance=gatelodge -o jsonpath='{range .items[*]}secret/{.spec.secretName}{"\n"}{end}' | grep -vx secret/gatelodge-ca-tls)
kubectl -n gatelodge delete secret gatelodge-ca-tls
kubectl -n gatelodge wait --for=create --timeout=60s secret/gatelodge-ca-tls
kubectl -n gatelodge delete $others
for secret in $others; do kubectl -n gatelodge wait --for=create --timeout=60s "$secret"; done
kubectl -n gatelodge rollout restart deployment -l app.kubernetes.io/instance=gatelodge
```

Then make sure that every certificate comes from the new CA. This must print one line:

```sh
for secret in $(kubectl -n gatelodge get certificates -l app.kubernetes.io/instance=gatelodge -o jsonpath='{range .items[*]}{.spec.secretName}{"\n"}{end}'); do
  kubectl -n gatelodge get secret "$secret" -o jsonpath='{.data.ca\.crt}' | base64 -d | sha256sum
done | sort -u
```

Applications that ask for decisions need their new certificate too. If the key of the certificate for browsers may have leaked, get a new one, [replace it](#restart-by-hand), and have the old one revoked by whoever issued it.

## Change the CA of the database

**First trust both, then change the server.** In the other order nothing can open a connection.

1. Put both certificates into the Secret, and wait until every service has them. The restart saves you the 30 minutes.

   ```sh
   cat old-ca.crt new-ca.crt > both-ca.crt
   kubectl -n gatelodge create secret generic database-ca --from-file=ca.crt=both-ca.crt --dry-run=client -o yaml | kubectl -n gatelodge apply -f -
   until kubectl -n gatelodge exec deployment/gatelodge-hydra -c hydra -- cat /run/database/ca.crt | cmp -s - both-ca.crt; do sleep 5; done
   kubectl -n gatelodge rollout restart deployment/gatelodge-iam deployment/gatelodge-worker
   kubectl -n gatelodge rollout status deployment/gatelodge-iam --timeout=5m
   kubectl -n gatelodge rollout status deployment/gatelodge-worker --timeout=5m
   ```

2. Give the server its new certificate and let it load that, for example with `SELECT pg_reload_conf()`. Open connections go on.
3. Take the old one out. The services restart by themselves. If the old CA may have leaked, do not wait for that either: [restart them](#restart-by-hand).

   ```sh
   kubectl -n gatelodge create secret generic database-ca --from-file=ca.crt=new-ca.crt --dry-run=client -o yaml | kubectl -n gatelodge apply -f -
   ```

If you did it in the wrong order: the login service and the worker keep the old CA and say `database-ca` and `chain`. They go on as long as the server has its old certificate. Hydra fails with each new connection. Put both certificates into the Secret.

## Replace the signing keys

Do this when a signing key may have leaked. Only someone who can run commands in the issuer's container can. Applications trust every key that Hydra publishes, so this deletes both of its sets. Open sessions go on. Whoever signs in within the next minute may have to try again.

```sh
kubectl -n gatelodge exec deployment/gatelodge-hydra -c hydra -- hydra delete jwk hydra.openid.id-token --endpoint http://127.0.0.1:4445
kubectl -n gatelodge exec deployment/gatelodge-hydra -c hydra -- hydra delete jwk hydra.jwt.access-token --endpoint http://127.0.0.1:4445
kubectl -n gatelodge rollout restart deployment gatelodge-iam
```

Then restart every application. Until then it may accept tokens made with the old key, for up to five minutes with `openid-client`. Check that it refuses the old key, or shut it out until old tokens have expired. Access tokens are not signed, so they outlive the key. If more than the key may have leaked, sign out everyone concerned, which ends those too.

**Without a minute of failed sign-ins**, for a routine change: publish the public half of the new key first, wait longer than the applications take to ask for new keys, and only then [add the private half](../OIDC.md#observed-hydra-behavior). Whoever does this sees the private key.

## Without cert-manager

Set `certificates.certManager: false` and make these Secrets, each with `tls.crt`, `tls.key` and `ca.crt`. Use one private CA for this installation and nothing else, because the services trust every name it signs. The subject is exactly the common name, and `ca.crt` holds one certificate.

| Secret | Common name | Use | Host names |
|---|---|---|---|
| `gatelodge-iam-server-tls` | `iam-server` | server | `iam.internal`, `gatelodge-iam.gatelodge.svc` |
| `gatelodge-hydra-tls` | `hydra-admin` | server | `hydra-admin.internal`, `gatelodge-hydra.gatelodge.svc` |
| `gatelodge-cerbos-tls` | `pdp` | server | `pdp.internal`, `gatelodge-cerbos.gatelodge.svc` |
| `gatelodge-iam-tls` | `iam` | client | |
| `gatelodge-edge-tls` | `edge` | client | |
| `gatelodge-worker-tls` | `revocation-worker` | client | |
| `gatelodge-provision-tls` | `hydra-provisioner` | client | |
| `gatelodge-metrics-tls`, only with [metrics](metrics.md) | `metrics-reader` | client | |
| `gatelodge-app-NAME-tls` | the application's `serviceIdentity` | client | |

New files are checked against this table, and refused if a name is missing.

The first `gatelodge` in each name is the release, and the one before `.svc` is the namespace.
