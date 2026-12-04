#!/usr/bin/env bash
# Install the Mandiant FLARE tools ARGUS can drive (capa, FLOSS) as SEPARATE programs in their own virtualenv, plus the pinned capa rule set and
# FLIRT signatures. Nothing here is imported by ARGUS: the engine runs the installed binaries as bounded subprocesses (engine/flare.py).
#
#   scripts/install_flare_tools.sh [PREFIX]          (default PREFIX: /opt/argus-tools/flare)
#
# Then point ARGUS at it (the script prints these lines and writes them to PREFIX/argus-flare.env):
#   ARGUS_CAPA_PATH, ARGUS_CAPA_RULES, ARGUS_CAPA_SIGS, ARGUS_FLOSS_PATH
#
# Pins: package versions below; rules and signatures by git commit AND by a tree hash computed after checkout (engine/flare.tree_sha256),
# so a moved tag or a tampered mirror is refused. Licences (verified, see docs/LICENSE_MATRIX.md): capa, FLOSS, capa-rules and the capa FLIRT
# signatures are Apache-2.0; their Python dependencies are permissive (MIT/BSD/Apache-2.0/MPL-2.0/PSF).
# Behind a TLS-intercepting proxy: export PIP_CERT / GIT_SSL_CAINFO with its CA bundle. Needs: python3 (3.10+), git.
set -euo pipefail
umask 022

PREFIX="${1:-/opt/argus-tools/flare}"
CAPA_VERSION="10.0.0"
FLOSS_VERSION="3.2.0"
CAPA_RULES_COMMIT="805f9eaccfb6a4e1ddffc809d71d1e2b5ccc15e5"     # capa-rules tag v10.0.0
CAPA_RULES_TREE="7fff862dd75ed9775669987139cffe5ce3643d9abd591cf1978715dc70b51ed9"
CAPA_SIGS_COMMIT="85813ebc5b99ccdbe43147e46796d0bd6700f30a"      # capa tag v10.0.0 (sigs/ directory)
CAPA_SIGS_TREE="2c094af0bf6bd8469baf5e73a61ec415f42f5f370817b0aadd1d08694673b834"
HERE="$(cd "$(dirname "$0")/.." && pwd)"

fetch() {   # fetch REPO COMMIT DEST: exactly that commit, shallow, verified by git's own object ids
  local repo="$1" commit="$2" dest="$3"
  rm -rf "$dest" && git init -q "$dest"
  git -C "$dest" fetch -q --depth 1 "https://github.com/mandiant/${repo}.git" "$commit"
  git -C "$dest" checkout -q FETCH_HEAD
  [ "$(git -C "$dest" rev-parse HEAD)" = "$commit" ] || { echo "commit mismatch for $repo" >&2; exit 1; }
}

tree() {    # tree DIR SUFFIX... -> "sha256 count"
  python3 -I "$HERE/scripts/flare_tree_hash.py" "$@"
}

mkdir -p "$PREFIX"
python3 -m venv "$PREFIX/venv"
"$PREFIX/venv/bin/pip" install -q --disable-pip-version-check --no-cache-dir "flare-capa==${CAPA_VERSION}" "flare-floss==${FLOSS_VERSION}"

work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
fetch capa-rules "$CAPA_RULES_COMMIT" "$work/rules"
rm -rf "$work/rules/.git" "$work/rules/.github"
fetch capa "$CAPA_SIGS_COMMIT" "$work/capa"

read -r rh rn <<<"$(tree "$work/rules" .yml .yaml)"
read -r sh sn <<<"$(tree "$work/capa/sigs" .sig .pat)"
[ "$rh" = "$CAPA_RULES_TREE" ] || { echo "capa-rules tree hash mismatch: got $rh" >&2; exit 1; }
[ "$sh" = "$CAPA_SIGS_TREE" ] || { echo "capa sigs tree hash mismatch: got $sh" >&2; exit 1; }

rm -rf "$PREFIX/capa-rules" "$PREFIX/capa-sigs"
mv "$work/rules" "$PREFIX/capa-rules"
mkdir -p "$PREFIX/capa-sigs" && cp "$work/capa/sigs/"*.sig "$PREFIX/capa-sigs/" && cp "$work/capa/LICENSE.txt" "$PREFIX/capa-sigs/LICENSE.txt"
chmod -R a+rX,go-w "$PREFIX"

"$PREFIX/venv/bin/capa" --version
"$PREFIX/venv/bin/floss" --version
cat > "$PREFIX/argus-flare.env" <<EOF
ARGUS_CAPA_PATH=$PREFIX/venv/bin/capa
ARGUS_CAPA_RULES=$PREFIX/capa-rules
ARGUS_CAPA_SIGS=$PREFIX/capa-sigs
ARGUS_FLOSS_PATH=$PREFIX/venv/bin/floss
EOF
echo "capa-rules: $rn rule files, tree $rh"
echo "capa sigs:  $sn files, tree $sh"
cat "$PREFIX/argus-flare.env"
