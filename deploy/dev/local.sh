#!/usr/bin/env bash
# Runs the login site and both demo applications on this machine with disposable data.
# SSO_POLICIES names another folder of policies. SSO_LOCAL_NAME and SSO_LOCAL_PORT make a second site
# that shares nothing with the first, to try a change to this script. Give them with every command.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
name=${SSO_LOCAL_NAME:-local}
# A dash could name a folder of another site, such as local-backup.
[[ $name =~ ^[a-z0-9]+$ ]] || { echo "SSO_LOCAL_NAME: use only a-z and 0-9." >&2; exit 1; }
export SSO_LOCAL_PORT=${SSO_LOCAL_PORT:-443}
# compose.names.yml reads both.
export SSO_LOCAL_DOMAIN=gatelodge.local SSO_LOCAL_LOGIN=sso.gatelodge.local
domain=$SSO_LOCAL_DOMAIN
export SSO_GENERATED="$here/.generated/$name"
SSO_POLICIES=$(cd "${SSO_POLICIES:-$here/../../policies}" && pwd)
export SSO_POLICIES
browser="$here/.generated/$name-browser"
backup="$here/.generated/$name-backup"
tool="$here/../../apps/iam/src/policy-tool.ts"
ca="$SSO_GENERATED/public/ca.pem"

die() { echo "$*" >&2; exit 1; }
compose() {
  docker compose -p "sso-$name" -f "$here/compose.yml" -f "$here/compose.demo.yml" \
    -f "$here/compose.local.yml" -f "$here/compose.names.yml" "$@"
}
# Passkeys belong to the name they were made for, so a site cannot change its names.
require_own_names() {
  grep -q "\"rpId\": \"$SSO_LOCAL_LOGIN\"" "$SSO_GENERATED/iam.json" ||
    die "This site has other names than $SSO_LOCAL_LOGIN. Run: $0 down, then $0 up. That deletes its people."
}
# The edge of the tests, with the names of this site. Written into the files that are there, because a
# container keeps the file it was started with.
name_edge() {
  local file
  mkdir -p "$SSO_GENERATED/nginx"
  for file in edge edge-iam edge-demo; do
    sed "s/\bid\.example\.test/$SSO_LOCAL_LOGIN/g; s/example\.test/$domain/g" "$here/nginx/$file.conf" \
      >"$SSO_GENERATED/nginx/$file.conf"
  done
  chmod -R a+rX "$SSO_GENERATED/nginx"
}
# Expects the policies that are in the folder now, also after a change to them. The same check as in
# front of Cerbos comes first, so files that would be refused leave the site as it is.
follow_policies() {
  local iam="$SSO_GENERATED/iam.json" catalog="$SSO_GENERATED/applications.json" revision copy
  revision=$(bun "$tool" show "$SSO_POLICIES" "$catalog") ||
    die "The policies are refused. The site stays as it is."
  copy=$(mktemp -d)
  if ! bun "$tool" copy "$SSO_POLICIES" "$copy" "$revision" "$catalog"; then
    rm -rf "$copy"
    die "The policies are refused. The site stays as it is."
  fi
  rm -rf "$copy"
  bun -e '
    const [iam, revision] = Bun.argv.slice(1);
    const config = await Bun.file(iam).json();
    config.policyVersion = revision;
    config.policyService.applications = "/run/sso/applications.json";
    await Bun.write(iam, JSON.stringify(config, null, 2));
  ' "$iam" "$revision"
}
# The database lives in memory, so a copy is kept from before anything changes, and the one before it.
# A database without an active person has nothing to keep and never replaces a copy.
back_up() {
  [ -n "$(compose ps -q --status running postgres 2>/dev/null)" ] || return 0
  local people
  people=$(compose exec -T postgres psql -U postgres -d iam -Atc \
    "SELECT count(*) FROM iam.principals WHERE state = 'active'" 2>/dev/null) || return 0
  [ "$people" -gt 0 ] || return 0
  mkdir -p "$backup"
  chmod 700 "$backup"
  local database
  for database in iam hydra; do
    (umask 077; compose exec -T postgres pg_dump -U postgres -Fc "$database" >"$backup/$database.new")
  done
  # Both are complete, so they can take the place of the last ones together.
  for database in iam hydra; do
    [ ! -f "$backup/$database.dump" ] || mv "$backup/$database.dump" "$backup/$database.previous.dump"
    mv "$backup/$database.new" "$backup/$database.dump"
  done
}
job() { compose run --rm -T "$@" </dev/null; }
# Every profile, or helpers started from one would stay behind.
remove_stack() { compose --profile '*' down -v --remove-orphans --timeout 2; }
browser_running() {
  local lock
  lock=$(readlink "$browser/profile/SingletonLock") && kill -0 "${lock##*-}" 2>/dev/null
}
# Brings the files of the site up to date.
prepare() {
  require_own_names
  back_up
  name_edge
  follow_policies
}
# The checker runs here, in front of Cerbos. If it refuses, a Cerbos that is running stays as it is.
start() { compose up -d --wait --wait-timeout 120 edge demo other worker; }
# These read their files only when they start: rules, certificates, policies and the code of the
# service. A proxy shares the network of its service, so it comes after it.
start_again() {
  compose restart cerbos iam demo other
  compose restart iam-proxy pdp-proxy worker hydra-admin-proxy edge
  # Without what they depend on, or the checker would replace the copy while Cerbos starts.
  compose up -d --no-deps --no-recreate --wait --wait-timeout 120 \
    cerbos pdp-proxy iam iam-proxy hydra-admin-proxy edge demo other worker
  # Running is not enough: a policy can be valid and still let nobody in.
  compose exec -T iam bun /repo/apps/iam/src/policy-tool.ts ask ||
    die "The site runs, but its policies do not answer as they should. See docs/AUTHORIZATION.md."
}

up() {
  if [ ! -f "$SSO_GENERATED/other.json" ] || [ -f "$SSO_GENERATED/unfinished" ]; then
    # A database that is still running would keep the old passwords.
    remove_stack
    rm -rf "$SSO_GENERATED"
    "$here/generate.sh" "$SSO_GENERATED" "" "$domain" "${SSO_LOCAL_LOGIN%%.*}"
  fi
  openssl x509 -checkend 3600 -noout -in "$ca" >/dev/null ||
    die "The certificates expire within the hour. Run: $0 renew"
  prepare
  start
  job operator register-applications
  job provision
  start_again
  echo "Ready on 127.0.0.1:$SSO_LOCAL_PORT. Next: $0 owner, then $0 browser"
}

# New certificates, and otherwise the same as up. The database is neither stopped nor changed.
renew() {
  [ -f "$ca" ] || die "Run $0 up first."
  ! browser_running || die "Close the local browser first. It has to learn the new CA."
  # Before the certificates, so that a refusal changes nothing.
  prepare
  local fresh="$SSO_GENERATED/renewal" file
  rm -rf "$fresh"
  mkdir "$fresh"
  "$here/certificates.sh" "$fresh" 30 "$domain" "${SSO_LOCAL_LOGIN%%.*}"
  # Written into the files that are there, because a container keeps the file it was started with.
  for file in "$fresh"/{public,service}/*; do
    cat "$file" >"$SSO_GENERATED/${file#"$fresh"/}"
  done
  rm -rf "$fresh"
  # After them, because nothing starts with one that has expired.
  start
  start_again
  openssl x509 -enddate -noout -in "$ca"
  echo "The site has a new CA. $0 browser learns it by itself. For Chrome, run: $0 trust"
}

open_browser() {
  [ -f "$ca" ] || die "Run $0 up first."
  local home="$browser/home" db="$browser/home/.pki/nssdb"
  if ! cmp -s "$ca" "$browser/ca.pem"; then
    ! browser_running || die "The CA has changed. Close the local browser, then run this again."
    rm -rf "$db" "$browser/ca.pem"
    mkdir -p "$db"
    chmod 700 "$browser"
    certutil -N -d "sql:$db" --empty-password
    certutil -A -d "sql:$db" -n "$nickname" -t C,, -i "$ca"
    cp "$ca" "$browser/ca.pem"
  fi
  # Arguments replace the pages to open.
  [ $# -gt 0 ] || set -- "https://admin.$domain" "https://$SSO_LOCAL_LOGIN/enroll" \
    "https://demo.$domain" "https://other.$domain"
  # X11 looks for its cookie in the real home. The basic store leaves the desktop keyring alone.
  export XAUTHORITY="${XAUTHORITY:-$HOME/.Xauthority}"
  HOME="$home" XDG_CONFIG_HOME="$home/.config" XDG_CACHE_HOME="$home/.cache" \
    XDG_DATA_HOME="$home/.local/share" exec chromium --user-data-dir="$browser/profile" \
    --no-first-run --no-default-browser-check --password-store=basic \
    --host-resolver-rules="MAP *.$domain 127.0.0.1:$SSO_LOCAL_PORT" "$@"
}

# The certificate store Chrome reads for this user. The CA is valid for names of this site only.
user_db="sql:$HOME/.pki/nssdb"
nickname="sso-$name disposable CA"
untrust() {
  [ -d "$HOME/.pki/nssdb" ] || return 0
  while certutil -L -d "$user_db" -n "$nickname" >/dev/null 2>&1; do
    certutil -D -d "$user_db" -n "$nickname"
  done
}
trust() {
  [ -f "$ca" ] || die "Run $0 up first."
  [ -d "$HOME/.pki/nssdb" ] || die "Start Chrome once first, so that its certificate store exists."
  untrust
  certutil -A -d "$user_db" -n "$nickname" -t C,, -i "$ca"
  echo "Chrome trusts the local CA until $0 down. /etc/hosts must name the sites too:"
  echo "127.0.0.1 $SSO_LOCAL_LOGIN issuer.$domain admin.$domain demo.$domain other.$domain"
}

down() {
  ! browser_running || die "Close the local browser first."
  remove_stack
  untrust
  rm -rf "$SSO_GENERATED" "$browser"
  [ ! -d "$backup" ] ||
    echo "Copies of the database, with password hashes, stay in $backup"
}

# The name of the site is the same in every checkout, and another one would delete its database.
require_own_site() {
  local ids folders folder
  ids=$(docker ps -aq --filter "label=com.docker.compose.project=sso-$name") ||
    die "Docker does not answer."
  [ -n "$ids" ] || return 0
  folders=$(xargs docker inspect -f '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' <<<"$ids") ||
    die "Docker did not say whose site sso-$name is. Try again."
  while IFS= read -r folder; do
    [ "$folder" = "$here" ] ||
      die "The site sso-$name belongs to $folder. Use its local.sh, or give this one an SSO_LOCAL_NAME."
  done <<<"$folders"
}

command=${1:-}
[ $# -eq 0 ] || shift
[ -z "$command" ] || require_own_site
case "$command" in
  up) up ;;
  owner) compose run --rm operator init ;;
  grant)
    # Docker would create a missing file as a directory.
    [ -f "$here/local-access.ts" ] || die "local-access.ts is missing."
    job local-access grant "$@"
    ;;
  invite | reset)
    [ $# -eq 2 ] || die "Usage: $0 invite EMAIL NAME | reset EMAIL REASON"
    job local-access "$command" "$@"
    ;;
  browser) open_browser "$@" ;;
  trust) trust ;;
  renew) renew ;;
  down) down ;;
  *) die "Usage: $0 up | owner | grant [EMAIL] | invite EMAIL NAME | reset EMAIL REASON | browser | trust | renew | down" ;;
esac
