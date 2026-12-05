#!/bin/sh
# Fails when the committed skills differ from what the program generates now.
set -e
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
sh scripts/gen-skills.sh "$d"
for s in usage grant; do
  if ! diff -u "skills/bouncer-$s/SKILL.md" "$d/bouncer-$s/SKILL.md"; then
    echo "error: skills/bouncer-$s/SKILL.md is stale; run scripts/gen-skills.sh"; exit 1
  fi
done
echo "ok: skills match the program"
