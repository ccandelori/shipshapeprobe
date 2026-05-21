#!/usr/bin/env bash
# Runs every shipshapesec test suite in sequence. Exits non-zero on the first
# failing suite. Each test file ends with (js/process.exit ...) and runs in
# its own nbb process, so they cannot share state.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR/.."

fail=0
while IFS= read -r f; do
  echo "== $f =="
  if ! npx --no-install nbb "$f"; then
    fail=1
    echo "FAIL: $f" >&2
  fi
done < <(find test/shipshape -type f -name '*_test.cljs' | sort)

exit "$fail"
