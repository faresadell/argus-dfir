#!/usr/bin/env bash
# Build the ARGUS Workstation bundle for Linux x86-64:  dist/workstation/argus-workstation-<version>-linux-x86_64.tar.gz
#
# Contents: the ARGUS Python packages and data (playbooks, hunts, collectors, Sigma/YARA baselines), the Python dependencies as
# manylinux wheels installed per Python version (3.11, 3.12, 3.13; the launcher picks the one on PATH), the production build of the
# console with the Node.js runtime it needs, the launcher, MANIFEST.json and SHA256SUMS.
# NOT included: third-party analysis tools (The Sleuth Kit, capa, FLOSS, ExifTool, qpdf). They are reported as unavailable unless the
# host provides them. The bundle is UNSIGNED: signing uses the owner's key at the final signing step.
#
# Needs: network access to PyPI (pip download of manylinux wheels), node, and apps/web built (npm ci && npm run build).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="${ARGUS_VERSION:-$(git -C "$ROOT" describe --tags --always --dirty 2>/dev/null || echo dev)}"
NAME="argus-workstation-$VERSION-linux-x86_64"
OUT="$ROOT/dist/workstation"
B="$OUT/$NAME"
NODE="${ARGUS_NODE_BIN:-$(command -v node)}"
SA="$ROOT/apps/web/.next/standalone"
[ -f "$SA/server.js" ] || { echo "build the console first: cd apps/web && npm ci && npm run build" >&2; exit 1; }
"$NODE" -e 'process.exit(process.platform === "linux" && process.arch === "x64" ? 0 : 1)' || { echo "node must be linux x64" >&2; exit 1; }

rm -rf "$B" "$OUT/$NAME.tar.gz"
mkdir -p "$B"/{bin,app,lib,web,node/bin}

# ARGUS itself, in the same relative layout as the container image (code finds deploy/ relative to its package)
mkdir -p "$B/app/packages/client" "$B/app/services" "$B/app/deploy"
cp -r "$ROOT/packages/core" "$B/app/packages/core"
cp -r "$ROOT/packages/client/argus_client" "$B/app/packages/client/argus_client"
cp -r "$ROOT/services/api" "$ROOT/services/runner" "$B/app/services/"
cp -r "$ROOT/capabilities" "$B/app/capabilities"
for d in sigma yara playbooks hunts collectors; do cp -r "$ROOT/deploy/$d" "$B/app/deploy/$d"; done
find "$B/app" -name __pycache__ -type d -prune -exec rm -rf {} +
find "$B/app" -name "*.pyc" -delete

# Python dependencies: binary wheels only (no build step runs), one tree per supported interpreter
REQS=(-r "$ROOT/requirements/core.txt" -r "$ROOT/requirements/api.txt" -r "$ROOT/requirements/auth.txt" -r "$ROOT/requirements/reporting.txt")
for v in 3.11 3.12 3.13; do
  tag="py${v/./}"
  python3 -m pip install --quiet --disable-pip-version-check --no-compile --target "$B/lib/$tag" --only-binary=:all: \
    --implementation cp --python-version "$v" --abi "cp${v/./}" --abi abi3 --abi none \
    --platform manylinux_2_28_x86_64 --platform manylinux_2_17_x86_64 --platform manylinux2014_x86_64 --platform any \
    "${REQS[@]}"
  rm -rf "$B/lib/$tag/bin"
done

# Console: the standalone server exactly as the container runs it
cp -r "$SA/." "$B/web/"
rm -rf "$B/web/.next/static" && cp -r "$ROOT/apps/web/.next/static" "$B/web/.next/static"
[ -d "$ROOT/apps/web/public" ] && cp -r "$ROOT/apps/web/public" "$B/web/public"
cp "$NODE" "$B/node/bin/node"
NODE_PREFIX="$(cd "$(dirname "$NODE")/.." && pwd)"
[ -f "$NODE_PREFIX/LICENSE" ] && cp "$NODE_PREFIX/LICENSE" "$B/node/LICENSE"

install -m 0755 "$ROOT/deploy/workstation/argus-workstation" "$B/bin/argus-workstation"
cp "$ROOT/deploy/workstation/README.txt" "$B/README.txt"

python3 - "$B" "$VERSION" "$("$NODE" --version)" "$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo unknown)" <<'PY'
import json, sys
from importlib.metadata import distributions
from pathlib import Path
b, version, node, rev = Path(sys.argv[1]), *sys.argv[2:]
deps = {}
for t in sorted(p.name for p in (b / "lib").iterdir()):
    deps[t] = sorted(f"{d.metadata['Name']}=={d.version}" for d in distributions(path=[str(b / "lib" / t)]))
m = {"product": "ARGUS Workstation", "version": version, "platform": "linux-x86_64", "source_revision": rev, "node": node,
     "python_dependencies": deps, "signed": False,
     "not_included": ["The Sleuth Kit", "capa", "FLOSS", "ExifTool", "qpdf", "Volatility 3", "tshark"],
     "isolation": "tool confinement uses the host kernel's Landlock and seccomp; run the isolation probe on the target host"}
(b / "MANIFEST.json").write_text(json.dumps(m, indent=1) + "\n")
PY
(cd "$B" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
tar -C "$OUT" --owner=0 --group=0 --numeric-owner --sort=name -czf "$OUT/$NAME.tar.gz" "$NAME"
(cd "$OUT" && sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256")
echo "{\"bundle\": \"$OUT/$NAME.tar.gz\", \"bytes\": $(stat -c %s "$OUT/$NAME.tar.gz")}"
