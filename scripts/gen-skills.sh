#!/bin/sh
# Writes the agent skills from the program itself, so a skill cannot disagree with the
# commands it describes. check-skills.sh fails when the committed copies are stale.
set -e
out=${1:-skills}
go build -o "${TMPDIR:-/tmp}/bouncer-gen.$$" ./cmd/bouncer-axi
trap 'rm -f "${TMPDIR:-/tmp}/bouncer-gen.$$"' EXIT
for s in usage grant; do
  mkdir -p "$out/bouncer-$s"
  "${TMPDIR:-/tmp}/bouncer-gen.$$" skill "$s" > "$out/bouncer-$s/SKILL.md"
done
