#!/usr/bin/env bash
# Portable evidence environment (env/portable/Dockerfile): the tool VERSIONS of env/rootfs.lock.json, built on any machine from pinned upstream
# sources that are checked before use (see the Dockerfile header for each source and how it is checked).
#   scripts/portable_env.sh build [--extra-ca FILE]   build the image (network needed). --extra-ca: a PEM bundle for a TLS-intercepting proxy,
#                                                     used by the build commands only and never stored in the image
#   scripts/portable_env.sh repro [--repo DIR]        run the capability tests in a clean clone of the committed HEAD INSIDE the container,
#                                                     regenerate probe + registry, and compare them with the committed files
# "PORTABLE ENV BUILT" says the image was built and its tools report the recorded versions; it says nothing about tests. "PORTABLE REPRO
# IDENTICAL" says the regenerated evidence equals the committed files byte for byte (provenance.json compared by outcomes only). Neither is an
# attestation or a release: the release gate and the owner key are untouched. The container needs CAP_SYS_ADMIN (the tool runner calls
# `unshare --net`), runs with no network and a read-only root, and is not a security boundary.
set -euo pipefail
invoked_from="$PWD"
cd "$(dirname "$0")/.."
abs() { case "$1" in /*) printf %s "$1" ;; *) printf %s "$invoked_from/$1" ;; esac; }
cmd="${1:-}"; [ $# -gt 0 ] && shift
repo="$PWD"; extra_ca=""
while [ $# -gt 0 ]; do
  case "$1" in
    --repo) repo="$(cd "$(abs "${2:-}")" && pwd)"; shift 2 ;;
    --extra-ca) extra_ca="$(abs "${2:-}")"; shift 2 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
case "$cmd" in build|repro) ;; *) echo "usage: $0 build [--extra-ca FILE] | repro [--repo DIR]" >&2; exit 2 ;; esac
for t in docker git sha256sum; do command -v "$t" >/dev/null || { echo "FAIL: $t is required" >&2; exit 1; }; done
docker info >/dev/null 2>&1 || { echo "FAIL: the docker daemon is not reachable" >&2; exit 1; }
# the image is named after everything that goes into it
tag=$(cat env/portable/Dockerfile env/portable/requirements.txt scripts/build_forensic_tools.sh | sha256sum | cut -c1-16)
image="argus-portable-env:$tag"
case "$cmd" in
build)
  args=(--network host -f env/portable/Dockerfile -t "$image")
  for v in http_proxy https_proxy no_proxy HTTP_PROXY HTTPS_PROXY NO_PROXY; do [ -n "${!v:-}" ] && args+=(--build-arg "$v"); done
  if [ -n "$extra_ca" ]; then [ -f "$extra_ca" ] || { echo "FAIL: --extra-ca $extra_ca is not a file" >&2; exit 1; }; args+=(--secret "id=extra_ca,src=$extra_ca"); fi
  ctx=$(mktemp -d); trap 'rm -rf "$ctx"' EXIT                       # a minimal context: only the files the Dockerfile copies
  mkdir -p "$ctx/env/portable" "$ctx/scripts"
  cp env/portable/Dockerfile env/portable/requirements.txt "$ctx/env/portable/"; cp scripts/build_forensic_tools.sh "$ctx/scripts/"
  DOCKER_BUILDKIT=1 docker build -q "${args[@]}" "$ctx" >/dev/null
  echo "PORTABLE ENV BUILT: image $image (its tools report the recorded versions; this proves nothing about tests)"
  ;;
repro)
  docker image inspect "$image" >/dev/null 2>&1 || { echo "FAIL: image $image not built; run: $0 build" >&2; exit 1; }
  [ -z "$(git -C "$repo" status --porcelain)" ] || { echo "FAIL: the working tree is not clean; repro checks committed content" >&2; exit 1; }
  head=$(git -C "$repo" rev-parse HEAD)
  # The checkout is owned by the host user, not by root in the container: git refuses such a repository unless it is named in
  # safe.directory. A local-path clone strips -c and GIT_CONFIG_COUNT from upload-pack, so the exception lives in a global config file on the
  # container's tmpfs (GIT_CONFIG_GLOBAL). It names /repo and /repo/.git (which upload-pack opens) only.
  docker run --rm --network none --read-only --tmpfs /work:exec --tmpfs /tmp:exec --cap-drop ALL --cap-add SYS_ADMIN \
    --security-opt no-new-privileges --security-opt apparmor=unconfined -e GIT_OPTIONAL_LOCKS=0 \
    -e GIT_CONFIG_GLOBAL=/work/.gitconfig \
    -v "$repo:/repo:ro" -v "$PWD/env:/envspec:ro" "$image" sh -c 'set -e
      git config --file /work/.gitconfig --add safe.directory /repo
      git config --file /work/.gitconfig --add safe.directory /repo/.git
      git clone -q /repo /work/src
      cd /work/src
      git checkout -q --detach '"$head"'
      [ "$(git rev-parse HEAD)" = '"$head"' ]
      python3 -I -B scripts/run_capability_tests.py --require-clean > /work/run.log 2>&1 || { tail -40 /work/run.log; echo "FAIL: capability tests did not all pass inside the container"; exit 1; }
      tail -1 /work/run.log
      python3 -I -B scripts/capability_registry.py record-probe
      python3 -I -B scripts/capability_registry.py generate >/dev/null
      python3 -I -B /envspec/compare_outputs.py /repo/capabilities /work/src/capabilities'
  echo "PORTABLE REPRO IDENTICAL at $head (outputs reproduced; not an attestation)"
  ;;
esac
