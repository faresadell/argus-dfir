#!/bin/sh
# Consistent-enough backup of a running compose stack: database dump first, then the evidence store / anchors volume, then the
# internal TLS volume. Writes deploy/docker/backups/<UTC timestamp>/ with SHA256SUMS. Contains EVIDENCE and secrets-adjacent material:
# store it encrypted and access-controlled. Restore procedure: DOCKER.md, "Backup and restore".
set -eu
cd "$(dirname "$0")"
C="docker compose -f compose.yaml"
P="$($C config --format json | python3 -c 'import json,sys; print(json.load(sys.stdin)["name"])')"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="backups/$TS"
umask 077
mkdir -p "$OUT"
# 1. database (custom format; roles are cluster-wide and are re-created by the migrate service on restore)
$C exec -T db pg_dump -U argus_owner -d argus -Fc --no-owner --no-privileges > "$OUT/argus.dump"
# 2. evidence store, anchors, upload staging (read-only mount; the API keeps running)
docker run --rm --user 0 -v "${P}_data:/data:ro" --network none --entrypoint tar argus:local -C /data -czf - . > "$OUT/data.tgz"
# 3. internal TLS material (CA certificate and service keys) — without it, restore issues a new internal CA, which is fine too
docker run --rm --user 0 -v "${P}_tls:/tls:ro" --network none --entrypoint tar argus:local -C /tls -czf - . > "$OUT/tls.tgz"
(cd "$OUT" && sha256sum argus.dump data.tgz tls.tgz > SHA256SUMS)
echo "backup written to deploy/docker/$OUT"
cat "$OUT/SHA256SUMS"
