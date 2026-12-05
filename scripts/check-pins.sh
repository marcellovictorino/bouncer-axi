#!/bin/sh
# VISION.md G6: every GitHub Action is pinned to a 40-hex commit hash.
bad=$(grep -hE '^[[:space:]]*-?[[:space:]]*uses:' .github/workflows/*.y*ml | grep -vE 'uses:[[:space:]]*[^@[:space:]]+@[0-9a-f]{40}([[:space:]]|$)')
if [ -n "$bad" ]; then echo "error: unpinned actions:"; echo "$bad"; exit 1; fi
echo "ok: all actions pinned to commit hashes"
