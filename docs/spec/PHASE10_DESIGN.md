# Phase 10 design: first real forensic integration after ExifTool and qpdf

Status: design written BEFORE implementation; facts below were verified in the build environment on 2026-10-17 (Linux x86-64 Firecracker VM, root, Python 3.13, gcc/make/cmake present, runc 1.5.1).

## 1. Candidates, checked against the actual environment
| Candidate | Installed? | Obtainable here? | Genuine input obtainable here? | Structured output | Verdict |
|---|---|---|---|---|---|
| Volatility 3 | no | `pip`/PyPI and apt unreachable (name resolution fails); GitHub reachable | NO memory image can be produced or obtained here (no acquisition tool, no downloadable sample through the allowed hosts); needs per-kernel symbol tables too | JSON renderer | Cannot be validated against genuine output -> not first |
| TShark | no | apt unreachable; Wireshark source build needs glib (present) plus many more libs, `libpcap` headers absent | a pcap could be hand-written, but then the "real" part would be mine, not a capture | `-T json` / `-T ek` | Heavy build, shaky provenance of inputs -> not first |
| Plaso / log2timeline | no | PyPI unreachable; large dependency tree | sources (evtx, registry...) not available | SQLite/JSONL | Not feasible here -> not first |
| **Sleuth Kit** | no -> **built from the official release tarball** (`sleuthkit-4.14.0.tar.gz`, sha256 `fb6ea1801bcfc4c7d3a283d7592c6bd65add655411749513b5c429b86541e9a9`, static libtsk, no optional libraries) | yes (GitHub release asset) | YES: real, byte-reproducible ext4 images made with the system `mke2fs -d` + `debugfs` (fixed UUID/hash seed/`E2FSPROGS_FAKE_TIME`) | `fls -r -p -m` body file (pipe-delimited, epoch seconds) | **Chosen** |

Why Sleuth Kit first: it is the only candidate for which a genuine, reproducible, independently inspectable input AND genuine tool output can both be produced here; it adds a capability ARGUS lacks entirely (looking inside a disk/filesystem image, including deleted entries, without mounting it); its filesystem timestamps are absolute instants (ext2/3/4 store UTC epoch seconds), which fit the Evidence Graph timeline without any guessing; the binary is small, links only libc/libstdc++/libm/libgcc and runs inside the existing rootfs model like qpdf.

## 2. Scope of the first integration (deliberately narrow)
- Tool: `fls` from The Sleuth Kit 4.14.0, command `fls -f ext -r -p -m / <image>` (explicit argv, no shell, filesystem type forced to `ext` so format auto-detection cannot pick another driver).
- Supported evidence: a RAW image of ONE ext2/ext3/ext4 filesystem starting at byte 0 (superblock magic 0xEF53 at offset 1080), new file kind `ext_fs`. NOT supported (refused with `unsupported_file_type`, never guessed): partitioned disk images (needs `mmls` + offsets), E01/AFF/VMDK containers, NTFS, FAT (FAT stores local time without a zone), HFS+, APFS, encrypted volumes.
- Output: body file lines. Parsed from the RIGHT (the 9 trailing fields are numeric/fixed; the name may contain `|`, verified with a real file named `odd|name dir`).
- Persisted observations (kind `metadata`, values = JSON of the parsed fields; the raw stdout is kept byte for byte as the run's raw output): one per entry `fls:entry:<n>` with path, inode, type, mode string, uid, gid, size, atime, mtime, ctime, crtime, deleted flag, symlink target; plus `fls:warnings` (stderr) and `fls:summary` (entry count, truncation).
- Graph: new artifact type `filesystem_timestamp` (schema version 2; basis `epoch_utc`), one per NON-ZERO timestamp (TSK prints 0 when the filesystem has no such time, e.g. crtime on ext2/3; a genuine 1970-01-01 is indistinguishable and is treated as absent, documented). New rule `fs_entry_match` v1 (same path, size and mtime in at least two DISTINCT evidence items -> entity `fs_entry_state`, assurance `bounded_inference`; it says "unchanged between the images", not "same machine"). The timeline picks the timestamps up automatically.

## 3. Provenance, limits, sandbox
- Provenance: existing run record (tool, exact version read INSIDE the container with `fls -V`, argv, exit code, evidence hash before/after, worker, rootfs digest, isolation settings) + raw output store. Nothing added to that model.
- Limits (profile `sleuthkit-fls`): 120 s wall, 120 s CPU, 2 GiB memory, 64 MiB raw output, 10 000 entries parsed (truncation flagged on the run).
- Sandbox: unchanged runc profile (no network, read-only rootfs, evidence mounted read-only, uid 65534, no capabilities, seccomp deny-list and the opt-in allow-list both exercised). The rootfs gains `/opt/fls/fls` + its `ldd` libraries via the existing `extra_tools` mechanism; no shell is added. No isolation control is relaxed.
- Known tool behaviours observed with real runs (all kept honest in the parser/docs): control characters in names are printed by TSK as `^` (lossy); names that are not valid UTF-8 are printed as raw bytes (no artifact is created for them, only the observation with escaped text); a TRUNCATED image can list a partial tree with exit code 0 (fls does not detect it; documented limitation); a non-ext file gives exit 1 with `Invalid magic value`.

## 4. Licensing
Sleuth Kit mixes licences by component (Apache-2.0, IBM Public License/CPL for the library, GPLv2 for `srch_strings` and `fiwalk`, others) per its `licenses/` directory; ARGUS runs `fls` as a separate process and never links or vendors it. Only `fls` is copied into the rootfs. Details in `docs/LICENSE_MATRIX.md`.

## 5. Migration and compatibility impact
- No SQL migration: artifact `type`/`rel_type`/entity `type` are free text in the database. Graph code constant `SCHEMA_VERSION` becomes 2. Foundational defect avoided up front: artifact ids/fingerprints of existing types must NOT change, otherwise a recompute would hit "artifact id exists with different content". Each type therefore records the schema version that introduced it (`since`), ids and fingerprints use it, and the old types keep byte-identical ids (regression test).
- Existing graph runs become `stale` (`version_changed`) until recomputed (intended).
- Old rootfs without `fls`: the worker reports the tool unavailable (jobs refused).

## 6. Test plan
Unit (recorded REAL output + clearly labelled SYNTHETIC malformed input), integration (live tool + fixture drift check, real ext4 images), isolation (real worker + runc, both seccomp modes, limits, hostile/truncated/garbage input), graph (real tool output end to end, determinism, freshness, quarantine, cross-case), PostgreSQL with split roles for the new rule/artifacts, API over HTTP (real tool through the worker, artifacts/timeline/report), schema regression (ids of old types unchanged), full regression of all existing directories.
