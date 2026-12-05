#!/bin/sh
# Builds the deterministic darwin archives and checksums.txt into $2.
# Shared by release.yml and check-repro.sh so the build flags exist once.
# usage: build-release.sh <version> <output-dir>
set -e
v="$1"; out="$2"
mkdir -p "$out"
for arch in arm64 amd64; do
  stage=$(mktemp -d)
  CGO_ENABLED=0 GOOS=darwin GOARCH=$arch go build -trimpath \
    -ldflags "-s -w -buildid= -X main.version=$v" -o "$stage/bouncer-axi" ./cmd/bouncer-axi
  touch -t 200001010000 "$stage/bouncer-axi"
  # --no-mac-metadata and --no-xattrs keep bsdtar from adding extended-attribute entries.
  COPYFILE_DISABLE=1 tar --no-mac-metadata --no-xattrs --uid 0 --gid 0 --numeric-owner \
    -cf - -C "$stage" bouncer-axi | gzip -n > "$out/bouncer-axi_${v}_darwin_${arch}.tar.gz"
  rm -rf "$stage"
done
(cd "$out" && shasum -a 256 ./*.tar.gz > checksums.txt)
