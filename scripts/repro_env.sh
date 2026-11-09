#!/usr/bin/env bash
# One command for the reproducible evidence environment (Phase 21).
#   scripts/repro_env.sh build   [--workdir D]   assemble rootfs.tar (refuses unless this machine matches env/rootfs.lock.json), check it, build the image OFFLINE
#   scripts/repro_env.sh verify  [--workdir D]   (build first) compare the image's filesystem inside a container with the lock
#   scripts/repro_env.sh gate    [--workdir D] [-- release_gate.py verify options]   the live release gate INSIDE the container (tools come from the image)
#   scripts/repro_env.sh repro   [--workdir D]   regenerate evidence/probe/registry in a clean clone INSIDE the container, compare with the committed files
#   (every command also takes --repo DIR: the checkout mounted read-only at /repo to gate or regenerate; default: this checkout)
#   scripts/repro_env.sh attest  --key PRIVATE_KEY [--identity ID]   (Phase 22) sign the CURRENT commit INSIDE the container: the live release-check runs against the pinned
#                                tools, so the signer needs neither the tools nor Python modules installed; the key is mounted read-only from outside the repo, never printed
#   scripts/repro_env.sh all     [--workdir D] [-- verify options]   build + verify + gate (not repro: it runs the capability tests and takes longer)
# Three separate claims, printed separately: "ENV BUILT" = the environment was rebuilt to the lock; "ENV VERIFIED" = its filesystem matches the lock;
# "RELEASE GATE PASSED" = the gate ran against it. None of them says the TESTS ran; only `repro` runs them, and its result is "outputs identical", not a signature.
# The container is a reproducibility aid, NOT a security boundary (it needs CAP_SYS_ADMIN because the tool runner calls `unshare --net`), and nothing here stops a
# push to master. Needs: docker (daemon running), python3, git. The image is built from a tar of files already installed here; nothing is pulled.
set -euo pipefail
invoked_from="$PWD"   # relative --repo/--workdir/--key paths are relative to where the command was typed
cd "$(dirname "$0")/.."
abs() { case "$1" in /*) printf %s "$1" ;; *) printf %s "$invoked_from/$1" ;; esac; }
cmd="${1:-}"; [ $# -gt 0 ] && shift
workdir="${TMPDIR:-/tmp}/argus-repro"
repo="$PWD"   # the checkout mounted read-only at /repo (gate, repro); the env/ files always come from THIS checkout
extra=()
key=""; identity="argus-release"
while [ $# -gt 0 ]; do
  case "$1" in
    --workdir) workdir="$(abs "${2:-}")"; shift 2 ;;
    --key) key="$(abs "${2:-}")"; shift 2 ;;
    --identity) identity="${2:-}"; shift 2 ;;
    --repo) repo="$(cd "$(abs "${2:-}")" && pwd)"; shift 2 ;;
    --) shift; extra=("$@"); break ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
case "$cmd" in build|verify|gate|repro|attest|all) ;; *) echo "usage: $0 build|verify|gate|repro|attest|all [--workdir D] [--repo D] [--key K] [-- options]" >&2; exit 2 ;; esac
for t in docker python3 git; do command -v "$t" >/dev/null || { echo "FAIL: $t is required" >&2; exit 1; }; done
docker info >/dev/null 2>&1 || { echo "FAIL: the docker daemon is not reachable" >&2; exit 1; }
git rev-parse --git-dir >/dev/null 2>&1 || { echo "FAIL: not a git checkout" >&2; exit 1; }
lock=env/rootfs.lock.json
[ -f "$lock" ] || { echo "FAIL: $lock missing" >&2; exit 1; }
tar_sha=$(python3 -I -B -c "import json;print(json.load(open('$lock'))['tar_sha256'])")
image="argus-evidence-env:${tar_sha:0:16}"
dockerx=()   # extra docker arguments (mounts) for one run
run() {  # run IMAGE-COMMAND... inside the container: no network, read-only root, repo mounted read-only
  docker run --rm --network none --read-only --tmpfs /work --tmpfs /tmp --cap-drop ALL --cap-add SYS_ADMIN --security-opt no-new-privileges \
    -e GIT_OPTIONAL_LOCKS=0 -v "$repo:/repo:ro" -v "$PWD/env:/envspec:ro" ${dockerx[@]+"${dockerx[@]}"} "$image" "$@"
}
do_build() {
  mkdir -p "$workdir"
  rm -f "$workdir/rootfs.tar" "$workdir/rootfs.tar.REJECTED"
  python3 -I -B env/build_rootfs.py build --out "$workdir"
  python3 -I -B env/build_rootfs.py check-tar "$workdir/rootfs.tar"
  docker build -q -t "$image" --build-arg "ROOTFS_SHA256=$tar_sha" -f env/Dockerfile "$workdir" >/dev/null
  echo "ENV BUILT: image $image from rootfs.tar sha256=$tar_sha (this proves nothing about tests)"
}
need_image() { docker image inspect "$image" >/dev/null 2>&1 || { echo "FAIL: image $image not built; run: $0 build" >&2; exit 1; }; }
do_verify() { need_image; run python3 -I -B /envspec/verify_env.py --lock /envspec/rootfs.lock.json; }
do_gate() {
  need_image
  [ -z "$(git -C "$repo" status --porcelain)" ] || { echo "FAIL: the working tree is not clean; the gate checks committed content" >&2; exit 1; }
  run python3 -I -B /repo/scripts/release_gate.py verify "${extra[@]}"
}
do_repro() {
  need_image
  [ -z "$(git -C "$repo" status --porcelain)" ] || { echo "FAIL: the working tree is not clean" >&2; exit 1; }
  run sh -c 'set -e
    git clone -q /repo /work/src && cd /work/src && git checkout -q --detach '"$(git -C "$repo" rev-parse HEAD)"'
    python3 -I -B scripts/run_capability_tests.py --require-clean > /work/run.log 2>&1 || { tail -30 /work/run.log; echo "FAIL: capability tests did not all pass inside the container"; exit 1; }
    python3 -I -B scripts/capability_registry.py record-probe
    python3 -I -B scripts/capability_registry.py generate
    python3 -I -B /envspec/compare_outputs.py /repo/capabilities /work/src/capabilities'
}
do_attest() {
  need_image
  [ -n "$key" ] || { echo "FAIL: attest needs --key PRIVATE_KEY (a file outside the repository)" >&2; exit 2; }
  [ -f "$key" ] && [ ! -L "$key" ] || { echo "FAIL: the key must be a regular file" >&2; exit 1; }
  keyabs="$(cd "$(dirname "$key")" && pwd)/$(basename "$key")"
  case "$(realpath "$keyabs")" in "$(realpath "$repo")"/*) echo "FAIL: the private key must live outside the repository" >&2; exit 2 ;; esac
  [ -z "$(git -C "$repo" status --porcelain -- . ':!release/attestation')" ] || { echo "FAIL: commit first; only release/attestation/ may differ" >&2; exit 1; }
  mkdir -p "$repo/release/attestation"
  dockerx=(-v "$keyabs:/key/release.key:ro" -v "$repo/release/attestation:/repo/release/attestation")
  run sh -c 'python3 -I -B /repo/scripts/release_gate.py attest --key /key/release.key --identity "$1"; rc=$?; chown -R '"$(id -u):$(id -g)"' /repo/release/attestation 2>/dev/null; exit $rc' sh "$identity"
}
case "$cmd" in
  attest) do_attest ;;
  build) do_build ;;
  verify) do_verify ;;
  gate) do_gate ;;
  repro) do_repro ;;
  all) do_build; do_verify; do_gate ;;
esac
