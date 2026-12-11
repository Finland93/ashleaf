#!/usr/bin/env bash
# Reproducible build check (Linux).
# Compares a published, signed APK with an unsigned APK you built yourself.
# The content of every zip entry must be bit-identical; only the v1 signature files
# (META-INF/*.SF, *.RSA, *.EC, *.DSA, MANIFEST.MF, stamp-cert-sha256) may be missing or differ.
# The v2/v3 signature block is not a zip entry, so it does not affect the comparison.
#
# Usage:
#   scripts/release/compare-apk.sh PUBLISHED.apk BUILT.apk [CERT_SHA256]
#   With CERT_SHA256 the signature is also checked with apksigner (exactly one signer).
#   apksigner is taken from $APKSIGNER, else $ANDROID_HOME/build-tools/37.0.0/apksigner.
#
# SECURITY-REVIEW: the exception list is closed and exact; everything else (also new or missing entries) is an error.
set -euo pipefail

if [ $# -lt 2 ]; then
    echo "Usage: $0 PUBLISHED.apk BUILT.apk [CERT_SHA256]" >&2
    exit 2
fi
published=$1
built=$2
cert=${3:-}
signature_entry='^META-INF/(MANIFEST\.MF|[^/]+\.(SF|RSA|EC|DSA)|stamp-cert-sha256)$'

entry_hashes() {
    local apk=$1 dup
    dup=$(unzip -Z1 "$apk" | sort | uniq -d)
    if [ -n "$dup" ]; then echo "Two entries with the same name in $apk: $dup" >&2; exit 1; fi
    unzip -Z1 "$apk" | grep -Ev "$signature_entry" | grep -v '/$' | LC_ALL=C sort | while IFS= read -r e; do
        printf '%s %s\n' "$(unzip -p "$apk" "$e" | sha256sum | cut -d' ' -f1)" "$e"
    done
}

a=$(mktemp); b=$(mktemp)
trap 'rm -f "$a" "$b"' EXIT
entry_hashes "$published" > "$a"
entry_hashes "$built" > "$b"

problems=0
while IFS= read -r line; do
    echo "ERROR: $line"; problems=$((problems + 1))
done < <(LC_ALL=C join -j2 -v1 <(LC_ALL=C sort -k2 "$a") <(LC_ALL=C sort -k2 "$b") | sed 's/^/only in published: /'
         LC_ALL=C join -j2 -v2 <(LC_ALL=C sort -k2 "$a") <(LC_ALL=C sort -k2 "$b") | sed 's/^/only in built: /'
         LC_ALL=C join -j2 <(LC_ALL=C sort -k2 "$a") <(LC_ALL=C sort -k2 "$b") | awk '$2 != $3 { print "content differs: " $1 }')

if [ -n "$cert" ]; then
    want=$(printf '%s' "$cert" | tr -cd '0-9A-Fa-f' | tr 'A-F' 'a-f')
    signer=${APKSIGNER:-${ANDROID_HOME:-}/build-tools/37.0.0/apksigner}
    if out=$("$signer" verify --min-sdk-version 34 --print-certs "$published" 2>&1); then :; else
        echo "ERROR: signature is not valid (apksigner verify)"; problems=$((problems + 1))
    fi
    # All signature schemes must show the same single certificate.
    digests=$(printf '%s\n' "$out" | sed -n 's/.*Signer.*certificate SHA-256 digest: \([0-9a-f]*\).*/\1/p' | sort -u)
    count=$(printf '%s' "$digests" | grep -c . || true)
    if [ "$count" -ne 1 ]; then
        echo "ERROR: signers: $count, exactly 1 required"; problems=$((problems + 1))
    elif [ "$digests" != "$want" ]; then
        echo "ERROR: signing certificate fingerprint does not match"; problems=$((problems + 1))
    fi
fi

echo "Entries: published $(wc -l < "$a"), built $(wc -l < "$b")"
if [ "$problems" -gt 0 ]; then
    echo "The APKs do not match" >&2
    exit 1
fi
echo "OK: content is bit-identical (apart from the signature)"
