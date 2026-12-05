#!/bin/sh
# Writes the agent skills and the audit prompt from the program itself, so none can
# disagree with the commands it describes. check-skills.sh fails when the committed
# copies are stale.
set -e
out=${1:-.}
bin="${TMPDIR:-/tmp}/bouncer-gen.$$"
go build -o "$bin" ./cmd/bouncer-axi
trap 'rm -f "$bin"' EXIT
for s in usage grant audit-setup; do
  mkdir -p "$out/skills/bouncer-$s"
  "$bin" skill "$s" > "$out/skills/bouncer-$s/SKILL.md"
done
mkdir -p "$out/audit"
"$bin" skill audit-prompt > "$out/audit/weekly-prompt.md"
