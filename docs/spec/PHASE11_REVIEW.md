# Phase 11 review: filesystem forensics completeness (honest ledger)

## Part A: review of Phase 10
- **Parser (`fls -m`)**: strict, rejects the whole output on any malformed line (tests with SYNTHETIC malformed lines and with real recorded output). Unchanged contract.
- **What exit 0 means**: documented in docs/spec/ANALYSIS.md ("What `fls` exit status 0 does and does not establish"), measured on real damaged images, with the cases it cannot detect listed and tested.
- **Rootfs build**: `build-rootfs` copies the binary to `/opt/<name>/<name>` and its `ldd` libraries; the tree digest is verified before every job. Phase 11 added `--mmls`. A defect was found and fixed: the run's `tool_path` recorded the first command-line argument (`runc:-f`) instead of the binary; it is now `runc:/opt/<tool>/<tool>` (asserted in the mmls worker test).
- **Version verification**: the version is read from INSIDE the container (`-V`) and compared in tests with the host binary; the worker reports the tool `unavailable` when the rootfs lacks it.
- **Output limits**: 64 MiB output for fls (kill on excess), 10 000 recorded entries (rest validated, quality becomes `known_incomplete`), 1 MiB / 512 rows for mmls.
- **Supported-filesystem validation**: only a bare ext2/3/4 image (superblock magic at 1080) reaches `fls`; MBR disks reach only `mmls`; GPT, FAT/NTFS boot sectors and bad signatures are `unknown` and refused; an ambiguous sector 0 is `ext_fs` with a note. INCOMPAT features never exercised here make a listing `uncertain`.
- **Licence**: findings taken from the source and licence files are in docs/LICENSE_MATRIX.md; no legal conclusion is drawn.

## Part B: result quality
`fls:quality` / `mmls:quality` observations, `listing` / `table_quality` artifact attributes, per-run report limitations, stale graph runs on normalizer bumps with history kept. `completeness_verified` is always false. Real-image tests: zeroed/garbage directory blocks, zeroed root, truncation, zeroed group descriptors, journal needing recovery, error state, honest deletion, lost directories; the undetectable cases are tested as undetected.

## Part C: chosen capability = partition discovery (`mmls`, DOS/MBR only)
Why: a real tool (mmls 4.14.0, same build) exists; genuine reproducible fixtures can be made (MBR + mke2fs partitions); no new parsing of untrusted content beyond a 512-byte read; the same sandbox profile fits. Not chosen: more filesystems (no reproducible NTFS/FAT fixture without tools that are absent here), deleted-entry handling (already visible as `deleted_marker`), content hashing (needs `icat`, reading file contents).
Limits: MBR only; the MBR in fixtures is written by the test builder (not fdisk); no files inside partitions are listed; no GPT/E01/NTFS/FAT support is claimed.
