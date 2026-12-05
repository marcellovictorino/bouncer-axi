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
