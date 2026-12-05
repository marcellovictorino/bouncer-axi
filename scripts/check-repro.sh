#!/bin/sh
# Plan B0: two builds of the same commit give identical bytes.
set -e
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
for i in 1 2; do
  CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -buildid=" -o "$d/b$i" ./cmd/bouncer-axi
done
cmp "$d/b1" "$d/b2" && echo "ok: reproducible build ($(shasum -a 256 "$d/b1" | cut -c1-16))"
