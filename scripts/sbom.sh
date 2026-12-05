#!/bin/sh
# CycloneDX SBOM for the shipped images: what is INSTALLED in argus:local (Python distributions, Debian packages, CPython) and
# argus-web:local (Alpine packages, Node.js), plus the web console's production npm dependencies from package-lock.json.
#   scripts/sbom.sh [VERSION] [OUTPUT]      default: git describe, dist/sbom/argus-<version>.cdx.json
# Images run with --network none, read-only, as their normal user; nothing in them is modified.
set -eu
cd "$(dirname "$0")/.."
VERSION="${1:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"
OUT="${2:-dist/sbom/argus-${VERSION}.cdx.json}"
API_IMAGE="${ARGUS_IMAGE:-argus:local}"
WEB_IMAGE="${ARGUS_WEB_IMAGE:-argus-web:local}"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
mkdir -p "$(dirname "$OUT")"
RUN="docker run --rm --network none --read-only"

$RUN -v "$(pwd)/scripts/sbom.py:/sbom.py:ro" --entrypoint python "$API_IMAGE" /sbom.py inventory > "$TMP/api.json"
set -- --inventory "api-image=$TMP/api.json"
if docker image inspect "$WEB_IMAGE" > /dev/null 2>&1; then
  $RUN --entrypoint cat "$WEB_IMAGE" /lib/apk/db/installed > "$TMP/apk-installed"
  $RUN --entrypoint cat "$WEB_IMAGE" /etc/os-release > "$TMP/os-release"
  NODE="$($RUN --entrypoint node "$WEB_IMAGE" --version)"
  python3 scripts/sbom.py apk-inventory --installed "$TMP/apk-installed" --os-release "$TMP/os-release" --runtime "node=$NODE" > "$TMP/web.json"
  set -- "$@" --inventory "web-image=$TMP/web.json"
else
  echo "sbom: $WEB_IMAGE not found; the web image's OS packages are not included (npm dependencies still are)" >&2
fi
python3 scripts/sbom.py build --version "$VERSION" "$@" --npm-lock "web-console=apps/web/package-lock.json" -o "$OUT"
sha256sum "$OUT"
