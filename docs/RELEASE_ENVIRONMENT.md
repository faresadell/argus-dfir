# Reproducible evidence environment and release-key custody (Phase 21)

Status: NOT production-ready. This file says what the environment establishes, what it does not, and how the project owner takes over the signing key.

## What it is
`env/` and `scripts/repro_env.sh` assemble a container image that holds the six tools the Capability Registry tracks (ExifTool, qpdf, `fls`, `mmls`, `mke2fs`, `debugfs`) and everything the evidence run needs (Python 3.13, git, OpenSSL, perl, util-linux, and the Python fixture builders), pinned by `env/rootfs.lock.json`.

| Component | Version | Source on the lock machine | What is pinned |
|---|---|---|---|
| qpdf | 11.9.0 | Ubuntu 24.04 package `qpdf` 11.9.0-1.1ubuntu0.1 | package version + sha256 of every file |
| mke2fs, debugfs | 1.47.0 | Ubuntu package `e2fsprogs` 1.47.0-2.4~exp1ubuntu4.1 | same |
| fls, mmls (The Sleuth Kit) | 4.14.0 | built from `tsk.tgz` on the lock machine | sha256 of the source tarball and of every installed file |
| ExifTool | 13.59 | tree installed on the lock machine (no tarball kept) | sha256 of every file only |
| Python | 3.13.16 | package `python3.13` 3.13.16-1+noble1 (the `+noble1` suffix suggests a third-party archive; its origin cannot be verified here) | package version + file digests |
| Pillow 12.3.0, reportlab 5.0.1, charset-normalizer 3.5.1 | pip | installed on the lock machine | sha256 of every file; NOT tracked by the Capability Registry |

Pillow and reportlab were not declared anywhere: running the mapped tests in the container failed until they were added (two ExifTool tests). Another undeclared dependency could still exist in tests the capability map does not run.

## Commands (one tool: `scripts/repro_env.sh`)
```
scripts/repro_env.sh build   # rebuild rootfs.tar (refuses unless this machine matches the lock), check its sha256, build the image OFFLINE
scripts/repro_env.sh verify  # inside a container, compare every file of the image with the lock
scripts/repro_env.sh gate -- --trusted-fingerprint sha256:<yours>   # release_gate.py verify INSIDE the container (tools come from the image)
scripts/repro_env.sh repro   # run the capability tests in a clean clone INSIDE the container, regenerate probe+registry, compare with the committed files
scripts/repro_env.sh all     # build + verify + gate
# every command accepts --workdir DIR and --repo DIR (the checkout mounted read-only at /repo)
```
Maintainer step when the environment must change: `python3 -I env/build_rootfs.py lock` on the lock machine, review the diff of `env/rootfs.lock.json`, re-run `repro`, commit.

## Three different claims (printed separately)
1. `ENV BUILT` : the tar was reassembled from files whose digests match the lock and its sha256 equals the lock's. Nothing about tests.
2. `ENV VERIFIED` : inside a container, every file of the image equals the image's manifest (whose sha256 the lock pins), nothing extra exists, and the six tools are the locked files. Nothing about tests.
3. `RELEASE GATE PASSED` : `release_gate.py verify` accepted the attestation and the live `release-check` inside that container. A signature still does not prove the tests ran.
Only `repro` runs the tests. Its result is "the regenerated outputs are identical", not an attestation.

## What is byte-for-byte reproducible (measured at the Phase 21 HEAD)
- `rootfs.tar`: two builds on the lock machine give the same sha256 (`env/rootfs.lock.json: tar_sha256`).
- `capabilities/evidence.json`, `tool_probe.json`, `registry.json`, `registry.sha256`: regenerated in the container from a clean clone, identical to the committed files.
- `capabilities/provenance.json`: volatile by design (`run_at`, `platform`, `source_commit`, per-test seconds/detail). It is compared only by test ids and outcomes, and its differences are printed.
- The image ID is NOT reproducible: the layer digests of two builds are equal but the image config carries a creation time. The pinned identity is the rootfs.tar sha256, checked by `verify`.

## Limits and trust boundary
- The environment is assembled from what is installed on one machine; no package is downloaded or signature-checked by this code. The lock records what that machine had; it does not prove that those packages are what an upstream archive published (dpkg's own checks are the only authority; the TSK tarball hash is not compared with an upstream hash; ExifTool has no tarball hash). A different machine can rebuild the same bytes only if it has the same packages and the same third-party files; otherwise `build` refuses.
- The sandbox had no network, so a rebuild from a pulled base image was not possible or tested.
- The container is a reproducibility aid, not a security boundary. It runs with no network and a read-only root, but needs `CAP_SYS_ADMIN` because the tool runner calls `unshare --net`.
- `perl` (ExifTool's runtime), `unshare`, shared libraries and the kernel are covered only through the file digests above, not by the Capability Registry's drift detection.
- Reproducing the outputs does not make the tests meaningful, does not protect plugins, and does not prevent a push to `master` (not branch-protected; no CI workflow exists).
- The Phase 20 attestation binds the content of the commit it was made for. Any later commit (including Phase 21) has no valid attestation until the owner signs it.

## Taking over the signing key (owner action)
The key in `release/trust/trusted_keys.json` was generated in a build sandbox. Do not rely on it.
```
umask 077
mkdir -p ~/argus-release-keys                       # OUTSIDE the repository
python3 -I scripts/release_gate.py keygen --private ~/argus-release-keys/release.key --public ~/argus-release-keys/release.pub
openssl pkey -pubin -in ~/argus-release-keys/release.pub -outform DER | sha256sum    # your fingerprint is sha256:<this hex>
```
1. Keep `release.key` on a machine you control (ideally offline or in a hardware-backed store); back it up; never commit, paste or log it.
2. Record the fingerprint somewhere that is not this repository (your password manager, a signed message, a document only you edit). That out-of-band copy is the trust anchor.
3. In a commit on the release branch: add `release.pub` to `release/trust/trusted_keys.json`, list the sandbox key's fingerprint (`sha256:6c4a6c9b67364b508e847a14f76538217dc8f0c162fff9156effc0bb018361d7`) under `revoked`, and commit.
4. Sign the release commit and commit the result: `python3 -I scripts/release_gate.py attest --key ~/argus-release-keys/release.key`, then commit `release/attestation/`.
5. Verify with the pinned fingerprint, never with the repository's trust file alone: `scripts/repro_env.sh gate -- --trusted-fingerprint sha256:<yours>` (or `scripts/ci_release.sh -- --trusted-fingerprint sha256:<yours>`).
Rotation or compromise: generate a new pair, add the new public key, put the old fingerprint in `revoked`, re-attest, and update the out-of-band record.
