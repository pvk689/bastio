#!/usr/bin/env bash
# Run the Postgres-backed Go tests (internal/store, internal/auth) and fail if
# any of them is skipped. Used by the `go-pg` CI job and runnable locally:
#   BASTIO_TEST_PG_URL='postgres://bastio:bastio@localhost:5432/bastio_citest?sslmode=disable' bash scripts/test-pg.sh
# The tests create/drop their own scratch databases (bastio_test_<n>) and run the
# migrations themselves (store.Migrate), so only a reachable server is needed.
set -euo pipefail
cd "$(dirname "$0")/.."

: "${BASTIO_TEST_PG_URL:?BASTIO_TEST_PG_URL must be set}"
export BASTIO_TEST_PG_REQUIRED=1

out=$(mktemp)
trap 'rm -f "$out"' EXIT

go test -race -count=1 -v ./internal/store ./internal/auth 2>&1 | tee "$out"
# pipefail propagates go test's status via tee; double check below.

runs=$(grep -Ec '^=== RUN' "$out" || true)
skips=$(grep -Ec '^[[:space:]]*--- SKIP' "$out" || true)
echo "PG-TEST-SUMMARY: total_run=$runs skipped=$skips"
if [ "$skips" -ne 0 ]; then
  echo "FAIL: $skips test(s) skipped in required-PG mode" >&2
  grep -E '^[[:space:]]*--- SKIP' "$out" >&2
  exit 1
fi
