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
- Reproducing the outputs does not make the tests meaningful, does not protect plugins, and does not prevent a push to `master`.
- The Phase 20 attestation binds the content of the commit it was made for. Any later commit (including Phase 21) has no valid attestation until the owner signs it.

## Taking over the signing key (owner action; Phase 22 tooling)
The key in `release/trust/trusted_keys.json` was generated in a build sandbox. Do not rely on it: whoever had access to that sandbox could have used it. The private key of the real release key must be created by you, on a machine you control, and must never pass through a chat, a CI log or this repository. Nothing in this project can do that step for you.
You need on your machine: `git` (a full clone, not shallow), `docker`, `python3`, `openssl` 3.x, and the exact checkout you want to release. You do NOT need ExifTool, qpdf, Sleuth Kit or e2fsprogs: the signing runs inside the pinned container. (Today the image can only be built on the lock machine; on any other machine `build` refuses, so run the signing step on a machine that has the image, or see "Limits".)
```
umask 077
mkdir -p ~/argus-release-keys                                   # OUTSIDE the repository
python3 -I scripts/release_gate.py keygen --private ~/argus-release-keys/release.key --public ~/argus-release-keys/release.pub
# prints your fingerprint (sha256:<hex>); write it down somewhere that is NOT this repository: that copy is the trust anchor
python3 -I scripts/release_gate.py trust-update --public ~/argus-release-keys/release.pub --id owner-1 \
    --revoked-fingerprint sha256:6c4a6c9b67364b508e847a14f76538217dc8f0c162fff9156effc0bb018361d7
git commit -am "trust the owner release key, revoke the sandbox key"
scripts/repro_env.sh attest --key ~/argus-release-keys/release.key --identity owner-1     # signs INSIDE the container; the key is mounted read-only, never printed
git add release/attestation && git commit -m "release attestation"
scripts/repro_env.sh gate -- --trusted-fingerprint sha256:<your fingerprint>               # must end with RELEASE GATE PASSED
```
`trust-update` accepts only Ed25519 public keys, refuses private-key files, duplicates, a re-added revoked key, and a result with no trusted key; it edits the file and nothing else. `attest` refuses a key inside the repository, an untrusted or revoked key, a dirty tree (only `release/attestation/` may differ) and a failing live `release-check`. After the attestation commit nothing else may change: any further commit (even documentation) needs a new attestation.
Keep `release.key` offline or in a hardware-backed store and back it up; if it is lost, generate a new pair and repeat the steps (add the new key, revoke the old fingerprint, re-attest, update your out-of-band record). If it is compromised, revoke it the same way and treat every attestation signed with it as untrusted.

## What is still not solved
- No owner key exists in the repository yet: until you run the steps above, no commit after Phase 20 has an attestation and the gate refuses it by design.
- No CI job rebuilds the **locked** image: a GitHub runner has neither the lock machine's installed packages nor network access to an upstream source that this project has verified, so the image cannot be rebuilt there (`build` would refuse), and the build-from-pulled-sources route that would allow it was not designed or tested. The GitHub API also reports `master` as unprotected and refuses to configure protection on this plan, so no automation could block a direct push anyway.
- The **locked** image can only be built on the lock machine's package set. A **portable** environment now exists beside it (2026-12-05, see below);
  it reproduces the tool versions and the evidence outputs, not the locked files.
- **Partial step (2026-12-04): pinned tools from verified sources.** `scripts/build_forensic_tools.sh` now builds TSK 4.14.0, qpdf 11.9.0 and
  ExifTool 13.59 from sources it checks before use:
  - TSK: release tarball, sha256 pinned (not compared with an upstream-published hash).
  - qpdf: release tarball, sha256 pinned; it equals upstream's `qpdf-11.9.0.sha256` file on the same GitHub release. That file's GPG signature was not verified.
  - ExifTool: git commit pinned; the `exiftool` script at that commit is byte-identical to the lock's (`tools.exiftool.sha256`), checked on every build.
    The rest of the ExifTool tree was not compared with the lock (the lock holds only a digest over the lock machine's layout).

  The CI job `forensic-tools` builds them and runs the tool-dependent tests, failing on any skip. The tests run as a non-root user, except
  those that need root (the rootful runc worker boundary and a loop-mount test).
  What this does **not** change: the binaries are compiled on the runner, so their hashes differ from the lock machine's. `repro_env.sh build`
  still refuses elsewhere, and the release gate is neither run against them nor loosened. A release still needs the owner key and the lock
  machine (or a lock regenerated from this build and reviewed by the owner).

## Portable evidence environment (2026-12-05)
`env/portable/Dockerfile` and `scripts/portable_env.sh build|repro` build the tool versions the evidence records on any machine with docker
and network access, from pinned sources that are checked before use:

| Component | Source | How it is checked |
|---|---|---|
| base | `ubuntu:24.04` | pinned by image digest |
| e2fsprogs (mke2fs, debugfs) | Ubuntu package `1.47.0-2.4~exp1ubuntu4.1`, the lock's exact version, from the dated archive `snapshot.ubuntu.com/ubuntu/20261201T000000Z` | apt checks the archive's signed Release file; the live archive is removed before any package is installed (only `ca-certificates` comes from it, to reach the HTTPS snapshot) |
| TSK 4.14.0, qpdf 11.9.0, ExifTool 13.59 | `scripts/build_forensic_tools.sh` | TSK tarball sha256 = the lock's; qpdf tarball sha256 = upstream's published `.sha256` (GPG not verified); ExifTool by git commit, its `exiftool` script byte-identical to the lock's |
| Python 3.13.18 | python-build-standalone release `20261201` | the tarball sha256 published in that release's `SHA256SUMS` |
| Pillow 12.3.0, reportlab 5.0.1, charset-normalizer 3.5.1 | PyPI wheels (the lock's versions) | `pip --require-hashes` |

The build fails unless every tracked tool reports the recorded version. `repro` clones the committed HEAD inside the container (no network,
read-only root, `CAP_SYS_ADMIN` only for `unshare --net`), reruns the mapped capability tests, regenerates `tool_probe.json` and the registry,
and compares them with the committed files using `env/compare_outputs.py`.

Measured here at commit 28c046e: 58 tests passed inside the container, no tool drift, and `evidence.json`, `tool_probe.json`, `registry.json`
and `registry.sha256` IDENTICAL to the committed files (`provenance.json` differs only in run time, commit and per-test details, as designed).
The CI job `portable-evidence` repeats this on every push.

What it establishes: the committed evidence reproduces from public, pinned sources, independently of the lock machine. What it does **not**
establish: the binaries are compiled during the build, so they are not the lock's files (`repro_env.sh verify` still applies only to the
locked image); it is not an attestation, it does not run the release gate, and it does not replace the owner key. Python, the snapshot date
and the base digest are new pins that the lock does not cover. An optional BuildKit secret (`--extra-ca`) serves a TLS-intercepting proxy;
it is mounted per build command and never copied into a layer (checked: none of the proxy bundle's own certificates is in any layer).
