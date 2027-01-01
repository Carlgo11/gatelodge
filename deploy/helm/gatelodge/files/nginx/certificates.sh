#!/bin/sh
# Starts nginx with copies of its certificates, and gives it new ones while it runs.
#
#   certificates.sh serve   check, copy, then become nginx
#   certificates.sh alive   does it still look for new files?
#
# nginx alone would take a certificate that has expired or is for another host, and would not start
# with a key that does not fit. So files are used only after they passed the checks below. They change
# together, because nginx reads them through one link. Whatever is refused, the old ones stay.
#
#   PORT             where nginx listens with the certificate
#   PUBLIC_HOSTS     at the edge: the hosts that browsers open, the issuer first
#   CLIENT_NAME      at the edge: the name in the certificate that it shows to the other services
#   SERVICE_HOSTS    in the other proxies: the names that callers check
#   PROXY_PROTOCOL   not empty if nginx expects the PROXY protocol
set -u
umask 077
given=/etc/tls-given
used=/etc/tls
options="daemon off; worker_shutdown_timeout 25s;"

if [ "${1-}" = alive ]; then
  # One from the future says nothing: the clock was set back.
  last=$(stat -c %Y "$used/.alive") || exit 1
  age=$(($(date +%s) - last))
  [ "$age" -ge 0 ] && [ "$age" -lt 120 ]
  exit
fi

# The sets that change on their own. A broken certificate for browsers must not keep the others back.
sets=
[ -z "${PUBLIC_HOSTS-}" ] || sets="public"
[ -z "${CLIENT_NAME-}" ] || sets="$sets client"
[ -z "${SERVICE_HOSTS-}" ] || sets="$sets service"
describe() { # set
  case $1 in
    public) pair=server ca='' hosts=$PUBLIC_HOSTS usage=sslserver ;;
    client) pair=client ca=service-ca.pem hosts='' usage=sslclient ;;
    service) pair=server ca=ca.pem hosts=$SERVICE_HOSTS usage=sslserver ;;
  esac
  files="$pair.pem $pair.key $ca"
}

now() { date +%s; }
quietly() { timeout 10 "$@" </dev/null 2>/dev/null; }
x509() { quietly openssl x509 -noout -in "$@"; }
# When a certificate starts or ends, in seconds. Takes the file and "start" or "end".
moment() {
  text=$(x509 "$1" "-${2}date" -dateopt iso_8601 | cut -d= -f2)
  [ -n "$text" ] && date -u -d "$text" +%s
}
current() {
  from=$(moment "$1" start) && to=$(moment "$1" end) && [ "$from" -le "$(now)" ] && [ "$(now)" -lt "$to" ]
}
# A line for people who read the log and for ssoctl. apps/iam/src/operator-answers.ts has the format.
say() { # event file [reason]
  expires=
  if [ "$1" != certificate.rejected ]; then
    expires=",\"expiresAt\":\"$(date -u -d "@$(moment "$used/$4" end)" +%Y-%m-%dT%H:%M:%SZ)\""
  fi
  printf '{"event":"%s","file":"%s"%s%s}\n' "$1" "$2" "$expires" "${3:+,\"reason\":\"$3\"}"
}

# With other keys nginx does not start, or it starts and then no connection works.
# apps/iam/src/certificates.ts has the same list.
strong() { # certificate
  x509 "$1" -text | awk '
    /Public Key Algorithm: /{kind=$NF}
    /Public-Key: \(/{gsub(/[^0-9]/, ""); bits=$0}
    /ASN1 OID: /{curve=$NF}
    END{exit !(kind == "rsaEncryption" && bits >= 2048 || kind == "ED25519" ||
      kind == "id-ecPublicKey" && curve ~ /^(prime256v1|secp384r1|secp521r1)$/)}'
}
verify() { quietly openssl verify -no-CApath -no-CAstore -purpose "$usage" "$@" >/dev/null; }
named() { # certificate
  if [ -z "$hosts" ]; then
    [ "$(x509 "$1" -subject -nameopt RFC2253)" = "subject=CN=$CLIENT_NAME" ]
    return
  fi
  # Without any, openssl looks at the common name. Browsers do not.
  x509 "$1" -ext subjectAltName | grep -q DNS: || return 1
  for host in $hosts; do x509 "$1" -checkhost "$host" >/dev/null || return 1; done
}
chained() { # folder
  if [ -n "$ca" ]; then
    verify -CAfile "$1/$ca" -untrusted "$1/$pair.pem" "$1/$pair.pem"
    return
  fi
  # Nobody here knows whom browsers trust. But if more certificates follow, one of them signed the first.
  awk '/-----BEGIN /{n++} n > 1' "$1/$pair.pem" >"$1/chain"
  [ -s "$1/chain" ] || cp "$1/$pair.pem" "$1/chain"
  verify -partial_chain -CAfile "$1/chain" "$1/$pair.pem"
}
# Prints the file at fault and the reason, or nothing if a folder has all that a set needs.
problem() { # set folder
  describe "$1"
  own=$2/$pair
  if [ -n "$ca" ]; then
    # The checks below look at the first one only, and the login service takes only one.
    { x509 "$2/$ca" && [ "$(grep -c -e '-----BEGIN ' "$2/$ca")" = 1 ]; } ||
      { echo service-ca unreadable && return; }
    strong "$2/$ca" || { echo service-ca configuration && return; }
    current "$2/$ca" || { echo service-ca dates && return; }
  fi
  key=$(quietly openssl pkey -in "$own.key" -passin pass: -pubout) || { echo "$1" unreadable && return; }
  if ! x509 "$own.pem"; then echo "$1" unreadable
  elif [ "$(x509 "$own.pem" -pubkey)" != "$key" ]; then echo "$1" pair
  elif ! strong "$own.pem"; then echo "$1" configuration
  elif ! current "$own.pem"; then echo "$1" dates
  elif ! named "$own.pem"; then echo "$1" names
  elif ! chained "$2"; then echo "$1" chain
  fi
}

# Never printed.
digest() { (cd "$1" 2>/dev/null && quietly sha256sum $files); }
# Copies a set into a new folder and names it in $copy. Fails if the files changed meanwhile.
copy() { # set
  describe "$1"
  copy=$(mktemp -d "$used/.$1.XXXXXX" 2>/dev/null) || return 1
  for file in $files; do
    [ ! -r "$given/$file" ] || cp -L "$given/$file" "$copy/$file" 2>/dev/null
  done
  taken=$(digest "$copy")
  [ "$taken" = "$(digest "$given")" ] && return
  rm -r "$copy"
  return 1
}
point() { # set folder
  ln -sfn "${2##*/}" "$used/.link" && mv -T "$used/.link" "$used/$1"
}
# Removes the copies of a set that nothing points to.
tidy() { # set
  for folder in "$used/.$1".??????; do
    [ ! -d "$folder" ] || [ "${folder##*/}" = "$(readlink "$used/$1")" ] || rm -r "$folder"
  done
}
# The liveness check wants to hear from the watcher every two minutes.
beat() { touch "$used/.alive"; }
accepted() { timeout 30 nginx -t -q -g "$options" </dev/null; }

# nginx has the number that this shell started with.
nginx=$$
workers() {
  cat /proc/[0-9]*/status 2>/dev/null |
    awk -v nginx=$nginx '/^Name:/{n=$2} /^Pid:/{p=$2} /^PPid:/{if (n == "nginx" && $2 == nginx) print p}'
}
served() {
  first=${hosts%% *}
  quietly curl -qsk --max-time 5 ${PROXY_PROTOCOL:+--haproxy-protocol} --resolve "$first:$PORT:127.0.0.1" \
    -o /dev/null -w '%{certs}' "https://$first:$PORT/" | openssl x509 -noout -fingerprint -sha256 2>/dev/null
}
# Lets nginx read its files again. True once new processes work, and serve what is in the files.
reload() {
  before=" $(workers | tr '\n' ' ')"
  kill -HUP $nginx || return 1
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    sleep 1
    beat
    new=
    for worker in $(workers); do
      case $before in *" $worker "*) ;; *) new=yes ;; esac
    done
    [ -n "$new" ] || continue
    [ -n "$hosts" ] || return 0
    [ "$(served)" != "$(x509 "$used/$pair.pem" -fingerprint -sha256)" ] || return 0
  done
  return 1
}
# Uses a copy instead of the old one, or goes back to that.
adopt() { # set folder
  old=$(readlink "$used/$1")
  point "$1" "$2" || return 1
  if accepted 2>/dev/null; then
    if reload; then
      rm -r "${used:?}/$old"
      return 0
    fi
    point "$1" "$old"
    reload
  else
    point "$1" "$old"
  fi
  return 1
}

loaded() { # set
  describe "$1"
  say certificate.loaded "$1" '' "$pair.pem"
  [ -z "$ca" ] || say certificate.loaded service-ca '' "$ca"
}
# What was refused for each set, when to try it again, and what was said about it when.
get() { eval "printf %s \"\${$1_$2-}\""; }
put() { eval "$1_$2=\$3"; }
refuse() { # set digest file reason
  # The same files are mentioned once an hour, others at once: somebody may be trying to repair them.
  [ "$2" = "$(get refused "$1")" ] || put said "$1" ''
  put refused "$1" "$2"
  put again "$1" $(($(now) + 60))
  if [ "$3 $4" != "$(get said "$1")" ] || [ "$(now)" -ge "$(get repeat "$1")" ]; then
    say certificate.rejected "$3" "$4"
    put said "$1" "$3 $4"
    put repeat "$1" $(($(now) + 3600))
  fi
}
look() { # set
  beat
  describe "$1"
  there=$(digest "$given")
  if [ "$there" = "$(digest "$used/$1")" ]; then
    # Otherwise the refusal would be the last word about files that are right again.
    [ -z "$(get said "$1")" ] || loaded "$1"
    put said "$1" ''
    put refused "$1" ''
    put failed "$1" ''
    return
  fi
  # Files that were refused can become usable: when they start to be valid, or once a name resolves.
  if [ "$there" = "$(get refused "$1")" ] && [ "$(now)" -lt "$(get again "$1")" ]; then return; fi
  if ! copy "$1"; then
    # Once or twice the files may just have changed. After that there is no room for them.
    put failed "$1" "$(get failed "$1")x"
    [ "$(get failed "$1")" = xxx ] || return
    put failed "$1" ''
    refuse "$1" "$there" "$1" configuration
    return
  fi
  put failed "$1" ''
  wrong=$(problem "$1" "$copy")
  if [ -z "$wrong" ]; then
    if adopt "$1" "$copy"; then
      put said "$1" ''
      loaded "$1"
      warned=0
      return
    fi
    wrong="$1 configuration"
  fi
  rm -r "$copy"
  refuse "$1" "$taken" ${wrong}
}
# Once a day, about whatever has a third of its time left. A renewal at exactly a third gets some hours.
warn() {
  [ "$(now)" -ge $((warned + 86400)) ] || return
  warned=$(now)
  for set in $sets; do
    describe "$set"
    for file in "$pair.pem" $ca; do
      from=$(moment "$used/$file" start) && to=$(moment "$used/$file" end) || continue
      [ $(((to - $(now)) * 100)) -le $(((to - from) * 33)) ] || continue
      name=$set
      [ "$file" != "$ca" ] || name=service-ca
      say certificate.expiring "$name" '' "$file"
    done
  done
}
watch() {
  warned=0
  while :; do
    beat
    warn
    for set in $sets; do look "$set"; done
    sleep "${CHECK_SECONDS:-10}"
  done
}

explain() { # file reason
  case $1 in
    public) what="The certificate for browsers" ;;
    service-ca) what="The private CA" ;;
    *) what="The certificate of this service" ;;
  esac
  case $2 in
    unreadable) why="cannot be read, or its key is missing" ;;
    pair) why="does not fit its key" ;;
    dates) why="is not valid now" ;;
    names) why="does not have the names it needs: ${hosts:-$CLIENT_NAME}" ;;
    configuration) why="has a key that does not work here, or there was no room to copy it" ;;
    chain) why="was not signed by the CA beside it, or is for another purpose" ;;
  esac
  echo "$what $why. nginx does not start. See docs/operations/certificates.md." >&2
}

beat
failed=
fallback=
for set in $sets; do
  tidy "$set"
  describe "$set"
  for file in $files; do ln -sfn "$set/$file" "$used/$file"; done
  # From before this container started again.
  kept=$(readlink "$used/$set")
  [ -z "$kept" ] || [ -z "$(problem "$set" "$used/$set")" ] || kept=
  for _ in 1 2 3 4 5; do
    copy "$set" && break
    copy=
    sleep 1
  done
  wrong="$set configuration"
  [ -z "$copy" ] || wrong=$(problem "$set" "$copy")
  if [ -z "$wrong" ]; then
    point "$set" "$copy" || exit 1
    [ -z "$kept" ] || fallback="$fallback $set=$kept"
  elif [ -z "$kept" ]; then
    say certificate.rejected ${wrong}
    describe "$set"
    explain ${wrong}
    failed=yes
  fi
done
[ -z "$failed" ] || exit 1
if [ -n "$fallback" ] && ! accepted; then
  for one in $fallback; do point "${one%%=*}" "${one#*=}"; done
fi
for set in $sets; do
  tidy "$set"
  loaded "$set"
done
watch &
# nginx gets the signals itself, and takes care of whatever is left when a part of this script ends.
exec nginx -g "$options"
