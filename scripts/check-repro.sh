#!/bin/sh
# Two release builds, each with an empty Go build cache, give identical
# archives (compared through checksums.txt), so no cache hit hides a difference.
set -e
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
for i in 1 2; do
  GOCACHE="$d/cache$i" scripts/build-release.sh v0.0.0-check "$d/out$i"
done
cmp "$d/out1/checksums.txt" "$d/out2/checksums.txt"
echo "ok: reproducible archives"; cat "$d/out1/checksums.txt"
# The release must carry the native approval dialog; a CGO_ENABLED=0 build compiles a stub that approves nothing.
tar xzf "$d/out1/bouncer-axi_v0.0.0-check_darwin_arm64.tar.gz" -C "$d"
if ! grep -aq bouncer_authenticate "$d/bouncer-axi"; then echo "error: release binary lacks the native approval dialog"; exit 1; fi
echo "ok: release binary carries the native approval dialog"
