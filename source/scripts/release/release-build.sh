#!/usr/bin/env bash
# Release build (Linux). Does not sign: signing is done by a human on an offline computer.
# Keys, passwords and keystore files never go into the repository.
#
# 1. Requires a clean working tree (release only from a commit), unless --allow-dirty.
# 2. Builds the release APK twice from a clean state and requires bit-identical results.
#    Every build also runs the release checks (manifest, dex, forbidden APIs).
# 3. Copies the unsigned APK to dist/ and writes a SHA256SUMS file.
#
# Run from the source folder:  scripts/release/release-build.sh [--allow-dirty]
set -euo pipefail

allow_dirty=0
[ "${1:-}" = "--allow-dirty" ] && allow_dirty=1
out_dir=dist
apk=app/build/outputs/apk/release/app-release-unsigned.apk

dirty=$(git status --porcelain 2>/dev/null || true)
if [ -n "$dirty" ] && [ "$allow_dirty" -ne 1 ]; then
    echo "Working tree has changes: release only from a commit (or --allow-dirty for a test build)" >&2
    exit 1
fi
commit=$(git rev-parse --verify --quiet HEAD 2>/dev/null || echo no-commit)

hashes=()
for i in 1 2; do
    ./gradlew --no-daemon -q clean assembleRelease || { echo "Build $i failed" >&2; exit 1; }
    hashes+=("$(sha256sum "$apk" | cut -d' ' -f1)")
done
if [ "${hashes[0]}" != "${hashes[1]}" ]; then
    echo "APKs differ: the build is not reproducible (${hashes[0]} / ${hashes[1]})" >&2
    exit 1
fi

version=$(sed -n 's/.*versionName = "\([^"]*\)".*/\1/p' app/build.gradle.kts | head -n 1)
name="ashleaf-$version-unsigned.apk"
mkdir -p "$out_dir"
cp "$apk" "$out_dir/$name"
printf '%s  %s\n' "${hashes[0]}" "$name" > "$out_dir/SHA256SUMS"

echo "Version: $version"
echo "Commit:  $commit$([ -n "$dirty" ] && echo ' (working tree has changes: NOT releasable)')"
echo "SHA-256: ${hashes[0]}"
echo "File:    $out_dir/$name"
echo "Next: sign the APK on an offline computer (apksigner), then publish the certificate fingerprint."
