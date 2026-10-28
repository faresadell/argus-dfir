#!/usr/bin/env bash
# Unified release gate for a local machine or any CI runner (Phase 20). Exit 0 ONLY after every step passed; "CI RELEASE PASSED" is printed last.
#   scripts/ci_release.sh [--tests none|unit|full] [-- <release_gate.py verify options>]
# Steps: (1) preconditions: a git checkout with full history, openssl and git available; (2) `release_gate.py verify` (live release-check + attestation);
# (3) the test group(s) chosen (default: unit; `full` = all 8 groups with ARGUS_REQUIRE_POSTGRES=1, which needs the PostgreSQL setup of the test suite).
# It does NOT prevent anyone from pushing to master (the repository's master is not protected), it only fails when run; and it checks the tools of THIS machine.
set -euo pipefail
cd "$(dirname "$0")/.."
tests=unit
verify_args=()
while [ $# -gt 0 ]; do
  case "$1" in
    --tests) tests="${2:-}"; shift 2 ;;
    --) shift; verify_args=("$@"); break ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
case "$tests" in none|unit|full) ;; *) echo "--tests must be none, unit or full" >&2; exit 2 ;; esac
for tool in git openssl python3; do command -v "$tool" >/dev/null || { echo "FAIL: $tool is required" >&2; exit 1; }; done
git rev-parse --git-dir >/dev/null 2>&1 || { echo "FAIL: not a git checkout" >&2; exit 1; }
[ "$(git rev-parse --is-shallow-repository)" = "false" ] || { echo "FAIL: shallow clone; fetch the full history" >&2; exit 1; }
echo "== release gate (live release-check + attestation) at $(git rev-parse HEAD)"
python3 -I -B scripts/release_gate.py verify "${verify_args[@]}"
if [ "$tests" != "none" ]; then
  export ARGUS_REQUIRE_POSTGRES=1
  groups="unit"
  [ "$tests" = "full" ] && groups="unit integration security isolation worker graph e2e api"
  for g in $groups; do
    echo "== tests/$g"
    python3 -I -B -m unittest discover -s "tests/$g" -p "test_*.py"
  done
fi
echo "CI RELEASE PASSED (tests=$tests)"
