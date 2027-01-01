#!/usr/bin/env bash
# Makes the secrets and certificates of the evaluation site once, and puts each into the volumes of
# the services that need it. A later start finds them and changes nothing.
set -euo pipefail
cat /repo/notice
refuse() {
  printf '\n%s\nRemove the site with its data, and start it again: docker compose down -v\n' "$1"
  exit 1
}
cd /volumes
found=$(cat ./*/.issued-with 2>/dev/null || true)
if [ -n "$found" ]; then
  for volume in *; do
    [ "$(cat "$volume/.issued-with" 2>/dev/null)" = "$ISSUED_WITH" ] ||
      refuse "This site was made with another version of the file, or its setup did not finish."
  done
  openssl x509 -checkend 86400 -noout -in edge-files/server.pem >/dev/null ||
    refuse "The certificates of this site have expired, or will within a day."
  printf '\nThis site was set up before. Its data is still there.\n'
  exit 0
fi

# In memory. The keys of the two certificate authorities are deleted here and never reach a volume.
/repo/deploy/dev/generate.sh /site/new "$DAYS"
umask 022
while read -r volume from to; do
  rm -rf "${volume:?}/$to"
  cp -r "${from/#\/site\///site/new/}" "$volume/$to"
done </repo/files
for volume in *; do echo "$ISSUED_WITH" >"$volume/.issued-with"; done
printf '\nMade new secrets and certificates. Starting the services takes a moment.\n'
