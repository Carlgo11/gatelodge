#!/usr/bin/env bash
# Creates disposable secrets and certificates in the directory given as $1. Never reuse them. The
# certificates are valid for $2 days, or as long as certificates.sh makes them. The site is below the
# domain $3, and people sign in at the name $4 there.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
out=${1:?usage: generate.sh <empty output directory> [days] [domain] [sign-in name]}
domain=${3:-example.test}
login=${4:-id}
umask 077
mkdir -p "$out"
chmod 700 "$out"
[ -z "$(ls -A "$out")" ] || { echo "refusing to write into a non-empty directory" >&2; exit 1; }
cd "$out"
# Stays behind when this is interrupted.
touch unfinished
mkdir secrets clients

"$here/certificates.sh" "$PWD" "${2:-}" "$domain" "$login"

for name in postgres iam-migrate iam-runtime iam-operator iam-worker hydra demo-client; do
  printf %s "$(openssl rand -hex 32)" >"secrets/$name"
done
# Seals authenticator secrets. Losing it means that everyone sets up their app again.
openssl rand -base64 32 >secrets/password-key
for name in demo other admin; do
  printf %s "$(openssl rand -hex 32)" >"clients/$name"
done

cat >hydra.yml <<YAML
dsn: postgres://hydra:$(cat secrets/hydra)@postgres:5432/hydra?sslmode=disable
serve:
  public:
    port: 4444
    host: 127.0.0.1
  admin:
    port: 4445
    host: 127.0.0.1
  cookies:
    same_site_mode: Lax
  tls:
    allow_termination_from: [127.0.0.1/32]
urls:
  self:
    issuer: https://issuer.$domain
  login: https://$login.$domain/login
  consent: https://$login.$domain/consent
  logout: https://$login.$domain/logout
  error: https://$login.$domain/error
secrets:
  system: [$(openssl rand -hex 32)]
  cookie: [$(openssl rand -hex 32)]
oidc:
  dynamic_client_registration:
    enabled: false
oauth2:
  pkce:
    enforced: true
strategies:
  access_token: opaque
ttl:
  login_consent_request: 10m
  # Applications keep their own sessions, so tokens only need to survive the exchange.
  auth_code: 1m
  access_token: 5m
  id_token: 5m
sqa:
  opt_out: true
YAML
# The version written in the files, so that both sides expect the same.
policies=$(sed -n "s/^  version: //p" "$here/../../policies/application.yaml")
cat >iam.json <<JSON
{
  "issuer": "https://issuer.$domain",
  "loginOrigin": "https://$login.$domain",
  "adminOrigin": "https://admin.$domain",
  "rpId": "$login.$domain",
  "trustedProxies": ["127.0.0.1"],
  "trustRoots": ["/run/sso/service-ca.pem"],
  "policyVersion": "$policies",
  "issuerAdmin": {
    "origin": "https://hydra-admin.internal:8445",
    "certificateFile": "/run/sso/iam.pem",
    "keyFile": "/run/sso/iam.key"
  },
  "policyService": {
    "origin": "https://pdp.internal:8443",
    "certificateFile": "/run/sso/iam.pem",
    "keyFile": "/run/sso/iam.key",
    "policies": "/run/sso/policies",
    "applications": "/run/sso/applications.json"
  },
  "database": {
    "host": "postgres",
    "port": 5432,
    "name": "iam",
    "user": "iam_runtime",
    "passwordFile": "/run/sso/db-password",
    "tls": { "mode": "local-plaintext" }
  },
  "passwords": { "keyFile": "/run/sso/password-key" },
  "portal": {
    "clientSecretFile": "/run/sso/portal-secret",
    "issuerOrigin": "https://hydra-admin.internal:8444"
  },
  "clients": [
    {
      "clientId": "demo",
      "serviceIdentity": "demo",
      "callbacks": ["https://demo.$domain/auth/callback"],
      "confirmed": "https://demo.$domain/confirmed",
      "launch": "https://demo.$domain/auth/login"
    },
    {
      "clientId": "other",
      "serviceIdentity": "other",
      "callbacks": ["https://other.$domain/auth/callback"],
      "confirmed": "https://other.$domain/confirmed",
      "launch": "https://other.$domain/auth/login"
    }
  ]
}
JSON
# Disposable resources. Their IDs are fixed so that the demo configuration can name them.
staging=d0000000-0000-4000-8000-000000000001
production=d0000000-0000-4000-8000-000000000002
elsewhere=d0000000-0000-4000-8000-000000000003
role=d0000000-0000-4000-8000-000000000004
cat >applications.json <<JSON
[
  {
    "clientId": "admin",
    "name": "Administration",
    "policy": { "absoluteMinutes": 480, "idleMinutes": 30 },
    "resources": [],
    "actions": {}
  },
  {
    "clientId": "demo",
    "name": "Demo",
    "policy": { "absoluteMinutes": 480, "idleMinutes": 60, "methods": ["passkey", "password"] },
    "resources": [
      { "id": "$staging", "kind": "project", "key": "staging", "label": "Staging" },
      { "id": "$production", "kind": "project", "key": "production", "label": "Production" }
    ],
    "actions": { "project": ["read", "deploy"] }
  },
  {
    "clientId": "other",
    "name": "Other",
    "policy": { "absoluteMinutes": 60, "idleMinutes": 15 },
    "claims": { "name": "name", "email": "email", "groups": "roles" },
    "resources": [
      { "id": "$elsewhere", "kind": "project", "key": "elsewhere", "label": "Elsewhere" },
      { "id": "$role", "kind": "role", "key": "admin", "label": "Administrator" }
    ],
    "actions": { "project": ["read", "deploy"], "role": ["hold"] }
  }
]
JSON
relying_party() { # client name projects
  cat >"$1.json" <<JSON
{
  "name": "$2",
  "origin": "https://$1.$domain",
  "issuer": "https://issuer.$domain",
  "clientId": "$1",
  "clientSecretFile": "/run/demo/client-secret",
  "projects": $3,
  "confirm": "https://$login.$domain/confirm",
  "iam": {
    "origin": "https://iam.internal:8447",
    "caFile": "/run/demo/service-ca.pem",
    "certificateFile": "/run/demo/client.pem",
    "keyFile": "/run/demo/client.key"
  }
}
JSON
}
relying_party demo Demo "{ \"staging\": \"$staging\", \"production\": \"$production\" }"
relying_party other Other "{ \"elsewhere\": \"$elsewhere\" }"
# Containers read these as other users. The 0700 parent directory keeps host users out.
chmod -R a+rX secrets clients hydra.yml ./*.json
rm unfinished
