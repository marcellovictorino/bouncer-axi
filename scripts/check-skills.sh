#!/bin/sh
# Fails when the committed skills or audit prompt differ from what the program generates now.
set -e
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
sh scripts/gen-skills.sh "$d"
for f in skills/bouncer-usage/SKILL.md skills/bouncer-grant/SKILL.md skills/bouncer-audit-setup/SKILL.md audit/weekly-prompt.md; do
  if ! diff -u "$f" "$d/$f"; then
    echo "error: $f is stale; run scripts/gen-skills.sh"; exit 1
  fi
done
echo "ok: skills and audit prompt match the program"
