#!/bin/sh
# VISION.md G6: go.mod must have no require block, so no outside packages.
if grep -Eq '^[[:space:]]*(require|replace)\b' go.mod; then
  echo "error: go.mod declares dependencies (G6 allows none)"; exit 1
fi
echo "ok: go.mod has no require block"
