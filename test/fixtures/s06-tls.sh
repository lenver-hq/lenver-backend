#!/bin/sh
set -eu

tls_dir=${1:?usage: s06-tls.sh TLS_DIR SIMULATOR_UDID}
simulator_id=${2:?usage: s06-tls.sh TLS_DIR SIMULATOR_UDID}

if [ -e "$tls_dir" ]; then
  printf '%s\n' 'TLS output directory already exists' >&2
  exit 1
fi

umask 077
mkdir -p "$(dirname "$tls_dir")"
mkdir "$tls_dir"

openssl req -x509 -new -newkey ec \
  -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve \
  -nodes -sha256 -days 2 -subj '/CN=Lenver S06 Local Test CA' \
  -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -keyout "$tls_dir/ca.key" -out "$tls_dir/ca.pem"
openssl req -new -newkey ec \
  -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve \
  -nodes -sha256 -subj '/CN=localhost' \
  -keyout "$tls_dir/localhost.key" -out "$tls_dir/localhost.csr"
printf '%s\n' 'subjectAltName=DNS:localhost' 'basicConstraints=critical,CA:FALSE' \
  'extendedKeyUsage=serverAuth' 'keyUsage=critical,digitalSignature' > "$tls_dir/leaf.ext"
openssl x509 -req -sha256 -in "$tls_dir/localhost.csr" -CA "$tls_dir/ca.pem" \
  -CAkey "$tls_dir/ca.key" -CAcreateserial -days 2 -extfile "$tls_dir/leaf.ext" \
  -out "$tls_dir/localhost.pem"
openssl verify -purpose sslserver -verify_hostname localhost \
  -CAfile "$tls_dir/ca.pem" "$tls_dir/localhost.pem"
xcrun simctl keychain "$simulator_id" add-root-cert "$tls_dir/ca.pem"
