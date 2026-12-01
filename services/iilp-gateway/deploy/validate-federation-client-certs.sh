#!/bin/sh
set -eu
CERT_DIR=${1:?usage: validate-federation-client-certs.sh CERT_DIR}
CA="$CERT_DIR/ca.pem"
CERT="$CERT_DIR/client.pem"
KEY="$CERT_DIR/client.key"
for file in "$CA" "$CERT" "$KEY"; do
  if [ ! -r "$file" ]; then echo "missing or unreadable: $file" >&2; exit 2; fi
done
# Require a currently valid chain and at least 30 days of remaining leaf validity.
openssl verify -purpose sslclient -CAfile "$CA" "$CERT"
openssl x509 -in "$CERT" -noout -checkend 2592000 >/dev/null || {
  echo "client certificate expires within 30 days" >&2; exit 1;
}
openssl x509 -in "$CERT" -noout -ext extendedKeyUsage | grep -q 'TLS Web Client Authentication' || {
  echo "client certificate lacks clientAuth EKU" >&2; exit 1;
}
CERT_PUB=$(openssl x509 -in "$CERT" -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256)
KEY_PUB=$(openssl pkey -in "$KEY" -pubout -outform DER | openssl dgst -sha256)
[ "$CERT_PUB" = "$KEY_PUB" ] || { echo "client certificate and private key do not match" >&2; exit 1; }
echo "Federation client certificate chain, EKU, expiry and key match: OK"
