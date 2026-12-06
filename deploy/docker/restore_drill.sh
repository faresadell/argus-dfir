#!/bin/sh
# Backup-and-restore drill for the Docker Compose deployment. It runs a THROWAWAY stack under its own project name, never your stack:
#   1. start the stack (db, migrate, bootstrap, api) and seed it: trial licence (ephemeral key), drill examiner, case, synthetic evidence
#   2. back it up with backup.sh (the same script you use)
#   3. destroy it: containers AND volumes (down -v)
#   4. restore it with the procedure in DOCKER.md, "Backup and restore"
#   5. verify: every evidence hash re-verified from the restored store, custody and audit chains intact, store reconciler consistent
#   6. destroy the drill stack and delete its backup
# Needs: deploy/docker/secrets (init-secrets.sh) and an up-to-date argus:local image (`docker compose -f compose.yaml build`, or --build).
# ARGUS_DRILL_SELFTEST=corrupt flips one byte of one restored object and passes only if verification then FAILS.
# Exit status 0 only if every check passed. Prints no secret: the expected state (it holds the drill examiner's password) stays in a
# private temporary file that is deleted at the end.
set -eu
cd "$(dirname "$0")"
export COMPOSE_PROJECT_NAME="${ARGUS_DRILL_PROJECT:-argus-drill}"
[ "$COMPOSE_PROJECT_NAME" != "argus" ] || { echo "drill: refusing to run as project 'argus' (that is your stack)" >&2; exit 2; }
C="docker compose -f compose.yaml"
[ -s secrets/admin_password ] || { echo "drill: run init-secrets.sh first" >&2; exit 2; }
SUBNET="$(sed -n 's/.*subnet: *\([0-9./]*\).*/\1/p' compose.yaml | head -1)"
for n in $(docker network ls -q); do
  if docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' "$n" | grep -qw "$SUBNET"; then
    case "$(docker network inspect -f '{{index .Labels "com.docker.compose.project"}}' "$n")" in
      "$COMPOSE_PROJECT_NAME") ;;
      *) echo "drill: subnet $SUBNET is used by docker network $(docker network inspect -f '{{.Name}}' "$n"); stop that stack first" >&2; exit 2 ;;
    esac
  fi
done
if [ "${1:-}" = "--build" ]; then $C build api; fi

TMP="$(mktemp -d)"; chmod 700 "$TMP"
BK=""
cleanup() {
  $C down -v --remove-orphans > /dev/null 2>&1 || true
  rm -rf "$TMP"
  [ -n "$BK" ] && rm -rf "$BK"
}
trap cleanup EXIT INT TERM
RUN="$C run --rm --no-deps -T -v $(pwd)/drill:/drill:ro bootstrap python /drill/drill.py"

echo "drill: [1/6] start and seed project $COMPOSE_PROJECT_NAME"
$C down -v --remove-orphans > /dev/null 2>&1 || true
$C up -d --quiet-pull api
$RUN seed > "$TMP/expected.json"
python3 -c 'import json,sys; e=json.load(open(sys.argv[1])); print("drill:       %d evidence items, %d audit entries" % (len(e["evidence"]), e["audit_checked"]))' "$TMP/expected.json"

echo "drill: [2/6] backup.sh (api stopped for a strictly consistent pair, as DOCKER.md recommends)"
$C stop api > /dev/null
out="$(sh ./backup.sh)"
BK="$(printf '%s\n' "$out" | sed -n 's|^backup written to deploy/docker/||p')"
[ -n "$BK" ] && [ -s "$BK/argus.dump" ] && [ -s "$BK/data.tgz" ] || { echo "drill: backup failed" >&2; exit 1; }
(cd "$BK" && sha256sum -c --quiet SHA256SUMS)

echo "drill: [3/6] destroy the stack, including volumes"
$C down -v --remove-orphans > /dev/null 2>&1
if docker volume ls -q | grep -q "^${COMPOSE_PROJECT_NAME}_"; then echo "drill: volumes survived down -v" >&2; exit 1; fi

echo "drill: [4/6] restore (DOCKER.md procedure)"
(cd "$BK" && sha256sum -c --quiet SHA256SUMS)
$C up -d --wait db
$C exec -T db pg_restore -U argus_owner -d argus --no-owner --exit-on-error < "$BK/argus.dump"
$C run --rm --no-deps -T --entrypoint tar bootstrap -C /var/lib/argus/data -xzpf - < "$BK/data.tgz"
$C up -d --wait api
if [ "${ARGUS_DRILL_SELFTEST:-}" = "corrupt" ]; then
  # Self-test of the drill itself: flip one byte of one restored evidence object. Verification MUST then fail.
  $C run --rm --no-deps -T --entrypoint python bootstrap -c 'import os,pathlib; p=next(q for q in pathlib.Path("/var/lib/argus/data/store").rglob("*") if q.is_file() and q.stat().st_size==4096); os.chmod(p,0o600); b=bytearray(p.read_bytes()); b[0]^=1; p.write_bytes(bytes(b)); print("drill: self-test corrupted one 4096-byte evidence object")'
fi

echo "drill: [5/6] verify the restored stack"
if [ "${ARGUS_DRILL_SELFTEST:-}" = "corrupt" ]; then
  if $RUN verify < "$TMP/expected.json"; then echo "drill: SELF-TEST FAILED: corruption was not detected" >&2; exit 1; fi
  echo "drill: self-test passed: the corrupted object was detected"; exit 0
fi
$RUN verify < "$TMP/expected.json"

echo "drill: [6/6] passed; removing the drill stack and its backup"
