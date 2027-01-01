#!/usr/bin/env bash
# Makes every secret an installation needs, once, in a new private directory:
#   secrets.yaml  for the cluster:  kubectl create -f secrets.yaml
#   roles.sql     for the database: psql -f roles.sql
# Both hold the same passwords. The client secret of the portal is always included.
set -euo pipefail
# Files are only ever added, and "cd" goes nowhere else.
set -o noclobber
unset CDPATH
# The statements are the ones the development stack uses.
roles=$(sed -n "/<<'SQL'/,/^SQL\$/{//!p}" "$(dirname "${BASH_SOURCE[0]}")/../dev/postgres/init.sh")

die() { echo "$*" >&2; exit 1; }
[ $# -gt 0 ] || die "Usage: create-secrets.sh NEW_DIRECTORY [CLIENT_ID...]"
out=$1
shift
clients=(admin "$@")
for client in "${clients[@]}"; do
  [[ $client =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]] || die "Not a client ID: $client"
done
[ -z "$(printf '%s\n' "${clients[@]}" | sort | uniq -d)" ] ||
  die "Name each client once. The portal's client, admin, is always included."

umask 077
# Fails if it exists. Replacing these values breaks an installation that already uses them.
mkdir -- "$out"
cd -- "$out"

hex() { openssl rand -hex 32; }
secret() { # name key value [key value...]
  printf -- '---\napiVersion: v1\nkind: Secret\nmetadata: { name: %s }\nstringData:\n' "$1"
  shift
  printf '  "%s": "%s"\n' "$@"
}

# One to a line, because a failure is noticed only in the last one of a line.
migrate=$(hex)
runtime=$(hex)
operator=$(hex)
worker=$(hex)
hydra=$(hex)
{
  for role in migrate runtime operator worker hydra; do
    printf "\\\\set %s '%s'\n" "$role" "${!role}"
  done
  # Whatever the server logs otherwise, it leaves out these statements and their passwords.
  printf '%s\n' '\set ON_ERROR_STOP on' "SET log_statement = 'none';" \
    "SET log_min_duration_statement = -1;" "SET log_min_error_statement = 'panic';" "$roles"
} >roles.sql

# Losing hydra-system or password-key makes stored data unreadable.
system=$(hex)
cookie=$(hex)
key=$(openssl rand -base64 32)
entries=()
for client in "${clients[@]}"; do
  value=$(hex)
  entries+=("$client" "$value")
done
{
  secret gatelodge-database iam-migrate "$migrate" iam-runtime "$runtime" \
    iam-operator "$operator" iam-worker "$worker" hydra "$hydra"
  secret gatelodge-keys hydra-system "$system" hydra-cookie "$cookie" password-key "$key"
  secret gatelodge-clients "${entries[@]}"
} >secrets.yaml
echo "Made $out/secrets.yaml and $out/roles.sql. Keep a copy where you keep other keys."
