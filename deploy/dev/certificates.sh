#!/usr/bin/env bash
# Creates two disposable CAs and every certificate in public/ and service/ of the directory $1, valid
# for $2 days. Browsers use names below the domain $3, and sign in at the name $4 there. The keys of the
# CAs are deleted, so a renewal replaces everything.
set -euo pipefail
cd "${1:?usage: certificates.sh <directory> [days] [domain] [sign-in name]}"
days=${2:-7}
domain=${3:-example.test}
login=${4:-id}
umask 077
mkdir public service ca-keys

ca() { # name subject [extra openssl arguments]
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days "$days" -subj "/CN=$2" \
    -addext basicConstraints=critical,CA:true -addext keyUsage=critical,keyCertSign,cRLSign \
    "${@:3}" -keyout "ca-keys/$1.key" -out "$1/ca.pem" 2>/dev/null
}
leaf() { # ca name usage san
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$2" \
    -keyout "$1/$2.key" -out "$2.csr" 2>/dev/null
  openssl x509 -req -in "$2.csr" -CA "$1/ca.pem" -CAkey "ca-keys/$1.key" -days "$days" -out "$1/$2.pem" \
    -extfile <(printf 'basicConstraints=critical,CA:false\nextendedKeyUsage=%s\nsubjectAltName=%s\n' "$3" "$4") 2>/dev/null
  rm "$2.csr"
}

# Browsers trust the public CA. Workloads authenticate each other with the service CA.
# A browser that trusts the public one accepts it for these names and no others.
ca public "Disposable public test CA" -addext "nameConstraints=critical,permitted;DNS:$domain,excluded;IP:0.0.0.0/0.0.0.0,excluded;IP:0:0:0:0:0:0:0:0/0:0:0:0:0:0:0:0"
ca service "Disposable service test CA"
leaf public edge serverAuth "DNS:issuer.$domain,DNS:$login.$domain,DNS:admin.$domain,DNS:demo.$domain,DNS:other.$domain"
leaf service hydra-admin serverAuth DNS:hydra-admin.internal
leaf service pdp serverAuth DNS:pdp.internal
leaf service iam-server serverAuth DNS:iam.internal
for identity in iam edge hydra-provisioner revocation-worker demo other; do
  leaf service "$identity" clientAuth "URI:urn:sso:workload:$identity"
done

# Containers read these as other users. The 0700 parent directory keeps host users out.
rm -r ca-keys
chmod -R a+rX public service
