#!/usr/bin/env bash
# Runs check-unit-suites.sh on made-up ctest logs. The suite names come from
# the script's own errors for an empty log, so this needs no update when a
# suite is added.
set -euo pipefail

check="$(dirname "$0")/check-unit-suites.sh"
dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT

: > "$dir/empty.log"
"$check" "$dir/empty.log" > "$dir/errors" || true
programs=$(sed -n 's/^::error::unit suite \(.*\) did not run$/\1/p' "$dir/errors")
suites=$(sed -n 's/^::error::no test of unit suite \(.*\) passed$/\1/p' "$dir/errors")
skipped=$(echo "$suites" | head -n 1)
if [ -z "$programs" ] || [ -z "$suites" ]; then
  echo "FAIL: no suite names in the errors for an empty log"
  exit 1
fi

# One line per assert-based program, and one passing test per Google Test
# suite except $skipped, whose only test is skipped.
{
  for p in $programs; do echo "1/1 Testing: $p"; done
  for s in $suites; do
    echo "[ RUN      ] $s.Case"
    if [ "$s" = "$skipped" ]; then
      echo "[  SKIPPED ] $s.Case (0 ms)"
    else
      echo "[       OK ] $s.Case (0 ms)"
    fi
  done
} > "$dir/skipped.log"
{ cat "$dir/skipped.log"; echo "[       OK ] $skipped.Other (0 ms)"; } \
  > "$dir/passed.log"
first_program=$(echo "$programs" | head -n 1)
grep -v "Testing: $first_program\$" "$dir/passed.log" > "$dir/no-program.log"

status=0
# expect <log> <exit status> [<error text>]
expect() {
  local out code=0
  out=$("$check" "$dir/$1" 2>&1) || code=$?
  if [ "$code" -ne "$2" ]; then
    echo "FAIL: $1: exit status $code, expected $2"
    status=1
  elif [ -n "${3:-}" ] && ! grep -qF -- "$3" <<< "$out"; then
    echo "FAIL: $1: no \"$3\" in the output"
    status=1
  else
    echo "ok: $1"
  fi
}
expect passed.log 0
expect skipped.log 1 "no test of unit suite $skipped passed"
expect no-program.log 1 "unit suite $first_program did not run"
exit $status
