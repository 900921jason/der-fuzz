#!/usr/bin/env bash
# Seed corpus: DER certificates for every algorithm pq-mini-ca supports (CA and leaf),
# plus every root in the system and Homebrew CA bundles.
set -euo pipefail
cd "$(dirname "$0")/.."
OPENSSL=${OPENSSL:-/opt/homebrew/opt/openssl@3/bin/openssl}
CA=../pq-mini-ca
OUT=corpus/seeds; mkdir -p "$OUT"
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
for alg in rsa3072 p256 mldsa44 mldsa65 mldsa87; do
  (cd "$CA" && .venv/bin/python -m pqca init-root "$W/$alg-root" --cn "Seed Root $alg" --alg "$alg" >/dev/null \
   && .venv/bin/python -m pqca init-sub "$W/$alg-sub" --parent "$W/$alg-root" --cn "Seed CA $alg" --alg "$alg" --permit-dns example.test >/dev/null \
   && .venv/bin/python -m pqca issue "$W/$alg-sub" --profile tls-server --cn www --san www.example.test --san "*.api.example.test" --san 10.1.2.3 --alg "$alg" --out "$W/$alg-leaf" >/dev/null)
  for f in "$alg-root/ca.cert.pem" "$alg-sub/ca.cert.pem" "$alg-leaf.cert.pem"; do
    $OPENSSL x509 -in "$W/$f" -outform DER -out "$OUT/$(echo "$f" | tr '/.' '__').der"
  done
done
n=0
for bundle in /etc/ssl/cert.pem /opt/homebrew/etc/ca-certificates/cert.pem; do
  [ -f "$bundle" ] || continue
  awk -v out="$W/b" '/BEGIN CERT/{n++} {print > (out n ".pem")}' "$bundle"
  for p in "$W"/b*.pem; do
    $OPENSSL x509 -in "$p" -outform DER -out "$OUT/root_$n.der" 2>/dev/null && n=$((n+1))
    rm -f "$p"
  done
done
# Drop duplicates (the two bundles overlap).
shasum -a 256 "$OUT"/*.der | sort | awk 'seen[$1]++ {print $2}' | xargs rm -f
echo "seeds: $(ls "$OUT" | wc -l | tr -d ' ') files ($n from CA bundles)"
