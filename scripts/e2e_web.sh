#!/usr/bin/env bash
# End-to-end test of the web console against a REAL, freshly initialised ARGUS stack on loopback:
#   API (session auth, SQLite in a temp dir) + engine runner + production build of the console, driven by Playwright/Chromium.
# Accounts get random passwords that live only in 0600 files inside the temp dir and are never printed.
# Evidence is SYNTHETIC (scripts/synthetic_evidence.py). Nothing here touches a real deployment.
#
# Needs: python3 with the repo's requirements, node >= 20.9, apps/web built (npm ci && npm run build), and the
# `playwright` npm package with a Chromium (set E2E_CHROMIUM to a browser binary if it is not where Playwright looks).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
API_PORT="${E2E_API_PORT:-18000}"
WEB_PORT="${E2E_WEB_PORT:-13000}"
WORK="$(mktemp -d)"
chmod 700 "$WORK"
PIDS=()
cleanup() {
  for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  # nothing started here may outlive the run (regression: an orphaned engine runner survived earlier runs)
  for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill -0 "$p" 2>/dev/null && { echo "e2e: process $p survived cleanup" >&2; kill -9 "$p" 2>/dev/null; }; done
  # Evidence originals are stored read-only (immutability); restore write permission on the temp tree only, then delete it.
  if [ "${E2E_KEEP:-0}" = "1" ]; then echo "e2e: kept $WORK"; else chmod -R u+w "$WORK" 2>/dev/null; rm -rf "$WORK"; fi
}
trap cleanup EXIT

# Optional isolated CI fixture. Abort if it cannot bind. Never use an existing inference server.
if [ "${E2E_SYNTHETIC_REVIEW:-0}" = "1" ]; then
  python3 -I "$ROOT/tests/fixtures/review_provider.py" "$WORK/model-ready" > "$WORK/model.log" 2>&1 &
  PIDS+=($!)
  for _ in $(seq 1 50); do [ -f "$WORK/model-ready" ] && break; sleep 0.1; done
  [ -f "$WORK/model-ready" ] || { echo "e2e: could not start synthetic review fixture"; exit 1; }
fi

for p in "$API_PORT" "$WEB_PORT"; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then echo "e2e: port $p is already in use"; exit 1; fi
done

export PYTHONPATH="$ROOT/packages/core:$ROOT/services/api:$ROOT/services/worker:$ROOT/services/runner:$ROOT/packages/client"
export ARGUS_DATA_DIR="$WORK/data" ARGUS_AUTH=session
cli() { python3 -m argus_core.cli "$@"; }
secret() { (umask 077; python3 -c 'import secrets; print("E2e-" + secrets.token_urlsafe(18) + "-9!")' > "$1"); }

secret "$WORK/admin.pw"; secret "$WORK/examiner.pw"
(umask 077; python3 -c 'import secrets; print(secrets.token_hex(32))' > "$WORK/mfa.key")   # ephemeral TOTP sealing key
export ARGUS_MFA_KEY_FILE="$WORK/mfa.key"
(cd "$WORK" && PYTHONPATH="$ROOT/packages/core" python3 -m argus_core.export keygen --out "$WORK/export.pem" > /dev/null)   # ephemeral export signing key
export ARGUS_EXPORT_SIGNING_KEY_FILE="$WORK/export.pem" E2E_WORK="$WORK"
ARGUS_PASSWORD_FILE="$WORK/admin.pw" cli bootstrap-admin --username e2e-admin > /dev/null
ARGUS_SESSION_FILE="$WORK/admin.session" ARGUS_PASSWORD_FILE="$WORK/admin.pw" cli login --username e2e-admin > /dev/null
ARGUS_SESSION_FILE="$WORK/admin.session" ARGUS_PASSWORD_FILE="$WORK/examiner.pw" cli user-create --username e2e-examiner --role examiner > /dev/null
ARGUS_SESSION_FILE="$WORK/runner.session" ARGUS_PASSWORD_FILE="$WORK/examiner.pw" cli login --username e2e-examiner > /dev/null
python3 "$ROOT/scripts/synthetic_evidence.py" "$WORK/evidence" > /dev/null

ARGUS_API_PORT="$API_PORT" python3 -m argus_api > "$WORK/api.log" 2>&1 & PIDS+=($!)
# exec the interpreter directly (not the cli() function): backgrounding a function forks a subshell, $! would be that subshell, and cleanup
# would leave the real runner orphaned with a database handle into the deleted temp dir.
ARGUS_SESSION_FILE="$WORK/runner.session" python3 -m argus_core.cli engine-serve --max-requests 3 --idle-poll 0.5 > "$WORK/runner.log" 2>&1 & PIDS+=($!)
# The console is built with output: "standalone"; run that server exactly as the container does.
SA="$ROOT/apps/web/.next/standalone"
[ -f "$SA/server.js" ] || { echo "e2e: build the console first (cd apps/web && npm ci && npm run build)"; exit 1; }
rm -rf "$SA/.next/static" && cp -r "$ROOT/apps/web/.next/static" "$SA/.next/static"
[ -d "$ROOT/apps/web/public" ] && cp -r "$ROOT/apps/web/public" "$SA/public"
ARGUS_API_URL="http://127.0.0.1:$API_PORT" ARGUS_COOKIE_SECURE=0 HOSTNAME=127.0.0.1 PORT="$WEB_PORT" \
  node "$SA/server.js" > "$WORK/web.log" 2>&1 & PIDS+=($!)

for _ in $(seq 1 60); do
  curl -fsS "http://127.0.0.1:$WEB_PORT/api/health" > /dev/null 2>&1 && break
  sleep 1
done
curl -fsS "http://127.0.0.1:$WEB_PORT/api/health" > /dev/null || { echo "e2e: stack did not become healthy"; tail -n 20 "$WORK/api.log" "$WORK/web.log"; exit 1; }

set +e
E2E_BASE="http://127.0.0.1:$WEB_PORT" E2E_ADMIN_PW_FILE="$WORK/admin.pw" E2E_EXAMINER_PW_FILE="$WORK/examiner.pw" \
  E2E_EVIDENCE_DIR="$WORK/evidence" E2E_SHOTS="${E2E_SHOTS:-}" E2E_API_URL="http://127.0.0.1:$API_PORT" \
  E2E_AGENT="$ROOT/apps/endpoint-agent/argus_endpoint.py" node "${E2E_SCRIPT:-$ROOT/apps/web/e2e/console.e2e.mjs}"
rc=$?
if [ "$rc" = 0 ] && [ "${E2E_SYNTHETIC_REVIEW:-0}" = "1" ] && [ "$(grep -c '^review request validated$' "$WORK/model.log")" != 3 ]; then
  echo "e2e: expected exactly one executive and two specialist calls"
  rc=1
fi
set -e
if [ $rc -ne 0 ]; then
  echo "---- api.log (tail)"; tail -30 "$WORK/api.log"
  echo "---- runner.log (tail)"; tail -30 "$WORK/runner.log"
  echo "---- web.log (tail)"; tail -30 "$WORK/web.log"
fi
exit $rc
