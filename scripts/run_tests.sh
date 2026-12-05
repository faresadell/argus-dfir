#!/usr/bin/env bash
# Runs every test directory with stdlib unittest (pytest is not installable in every environment;
# all tests remain pytest-compatible). Exits non-zero if any directory fails.
#
# Skipped tests are never hidden: they are listed with their reason at the end.
# Set ARGUS_REQUIRE_POSTGRES=1 (CI) to turn "PostgreSQL unavailable" skips into failures.
set -u
cd "$(dirname "$0")/.."
rc=0
log="$(mktemp)"
trap 'rm -f "$log"' EXIT
for d in unit integration security isolation worker graph e2e api; do
  echo "=== tests/$d ==="
  python3 -I -m unittest discover -s "tests/$d" -p "test_*.py" -v >"$log.$d" 2>&1 || rc=1
  grep -E "^(Ran |OK|FAILED|FAIL:|ERROR:)" "$log.$d"
  grep -E " \.\.\. skipped " "$log.$d" >>"$log" || true
  # Every failure's traceback: unittest prints them from the first "=====" line up to "Ran N tests". Capped per directory.
  if grep -qE "^(FAIL|ERROR):" "$log.$d"; then
    awk '/^=+$/ && length($0)>=20 {p=1} /^Ran [0-9]+ tests? in/ {p=0} p' "$log.$d" | head -n 400
  fi
  rm -f "$log.$d"
done
if [ -s "$log" ]; then
  echo
  echo "=== SKIPPED TESTS (not run, NOT passed) ==="
  sed -E 's/^(test_[A-Za-z0-9_]+) \(([^)]*)\).* \.\.\. skipped /\2.\1: /' "$log" | sort | uniq -c | sort -rn | head -40
fi
exit $rc
