#!/bin/sh
set -eu
umask 077
case "$1" in
 server) use=serverAuth;;
 client) use=clientAuth;;
 *) echo 'Usage: sh keygen.sh server|client NEW_DIR' >&2; exit 2;;
esac
dir=$2
mkdir -m 700 "$dir"  # refuse to reuse a directory
printf '[req]\ndistinguished_name=dn\n[dn]\n' > "$dir/req.cnf"
openssl req -config "$dir/req.cnf" -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -x509 -sha256 -nodes -days 365 -subj "/CN=lq-$1" \
  -addext 'basicConstraints=critical,CA:FALSE' \
  -addext "extendedKeyUsage=$use" -addext 'keyUsage=critical,digitalSignature' \
  -keyout "$dir/key.pem" -out "$dir/me.pem"
rm "$dir/req.cnf"
openssl x509 -in "$dir/me.pem" -noout -fingerprint -sha256 -enddate
echo "Copy only $dir/me.pem to the other end as peer.pem via a trusted channel."
