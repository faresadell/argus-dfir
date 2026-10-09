#!/usr/bin/env bash
# Runs every test directory with stdlib unittest (pytest is not installable in the current
# environment; all tests remain pytest-compatible). Exits non-zero if any directory fails.
set -u
cd "$(dirname "$0")/.."
rc=0
for d in unit integration security e2e; do
  echo "=== tests/$d ==="
  python3 -I -m unittest discover -s "tests/$d" -p "test_*.py" || rc=1
done
exit $rc
