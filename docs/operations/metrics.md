# Metrics

The login service can offer numbers to Prometheus, or to anything else that reads its text format. **This is off by default.** The page names no person, address, application or group. Whoever reads it still learns how much the service is used, and when.

## Turn it on

```yaml
metrics:
  enabled: true
  # Who may connect, as NetworkPolicy peers. Nobody without it.
  from:
    - namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: monitoring } }
```

After the upgrade the page is at `https://gatelodge-iam.gatelodge.svc:8448/metrics`, and it asks for a certificate. cert-manager puts one into the Secret `gatelodge-metrics-tls`. It opens this page and nothing else. [Without cert-manager](certificates.md#without-cert-manager), make it yourself.

Give that Secret to your monitoring system as files. Kubernetes doesn't share a Secret between namespaces, so copy it, and copy it again after a renewal, at the latest six months later. For Prometheus:

```yaml
scrape_configs:
  - job_name: gatelodge
    scheme: https
    tls_config:
      ca_file: /etc/prometheus/gatelodge/ca.crt
      cert_file: /etc/prometheus/gatelodge/tls.crt
      key_file: /etc/prometheus/gatelodge/tls.key
    static_configs:
      - targets: [gatelodge-iam.gatelodge.svc:8448]
```

To turn it off, set `enabled: false`. The port, the certificate and the rule are gone with it. cert-manager leaves the Secret, so delete that too.

## What it says

| Name, after `gatelodge_` | Meaning |
|---|---|
| `requests_total`, `request_seconds` | Requests by `part` (`sign-in`, `portal`, `private api`) and kind of `answer`, and how long they took |
| `sign_ins_total` | Completed sign-ins by `method` |
| `sign_in_refusals_total` | Applications that were refused a sign-in, by [the reason in the log](troubleshooting.md#signing-in-to-an-application-fails) |
| `decisions_total` | Access decisions: `allow`, `deny`, `step_up`, `unavailable`, and `refused` for a session that is not valid |
| `events_total` | What the login service writes to the audit log, or leaves out because there are too many refusals, by `type` and `outcome` |
| `policy_last_answer_timestamp_seconds`, `policy_last_failure_timestamp_seconds` | When the policy service last answered, and when it last did not |
| `sign_outs` | Sign-outs the issuer has not confirmed: `waiting`, and `failed` for those that were given up. Missing if counting them took too long |
| `database_up` | 1 if the database answered. Looked at every 15 seconds at most |
| `certificate_expiry_timestamp_seconds` | When the certificates end that the login service uses |
| `start_time_seconds` | When it started. Every count begins at zero then |

**What is not in it.** The edge, the worker, Hydra and Cerbos have no page. The certificate for browsers isn't there either. What an operator does, such as an owner's recovery, happens in another program, so watch the audit log for it. `ssoctl status` looks at all of these, except the audit log.

## Alerts

A start, in the format of Prometheus. Choose your own limits. If the CA of your database lives only for weeks, leave out `file="database-ca"` in `GatelodgeCertificateEnds`.

```yaml
groups:
  - name: gatelodge
    rules:
      - alert: GatelodgeSilent
        expr: absent(up{job="gatelodge"} == 1)
        for: 5m
        annotations: { summary: The login service gives no numbers. Nobody may be able to sign in. }
      - alert: GatelodgeDatabaseAway
        expr: gatelodge_database_up == 0
        for: 2m
        annotations: { summary: The login service does not reach its database. }
      - alert: GatelodgeNoDecisions
        expr: increase(gatelodge_decisions_total{decision="unavailable"}[10m]) > 0
        annotations: { summary: Access was refused because the policy service did not answer. }
      - alert: GatelodgeSignOutsFailed
        expr: gatelodge_sign_outs{state="failed"} > 0
        annotations: { summary: The issuer does not know of some sign-outs. Run ssoctl retry-revocations. }
      - alert: GatelodgeSignOutsWaiting
        expr: gatelodge_sign_outs{state="waiting"} > 0
        for: 30m
        annotations: { summary: Sign-outs do not reach the issuer. }
      - alert: GatelodgeCertificateEnds
        expr: gatelodge_certificate_expiry_timestamp_seconds - time() < 30 * 86400
        annotations: { summary: A certificate was not renewed and ends within 30 days. }
      - alert: GatelodgeManyFailedSignIns
        expr: increase(gatelodge_events_total{type="authentication.failed"}[15m]) > 50
        annotations: { summary: Many sign-ins fail. Somebody may be guessing. }
```
