# Phase 13 review: filesystem metadata and deleted-entry forensics (honest ledger)

## Baseline
Branch feature/phase12-partition-aware-filesystems at c49e9f2: 1164 tests, 0 failures, 0 skips (1998 s).

## fls 4.14.0 semantics (measured)
- `(deleted)`: name entry unallocated and inode unallocated or unreadable. `(deleted-realloc)`: name unallocated but inode allocated now, so size and times belong to another file.
- An allocated name does not tell whether its inode is allocated.
- No dtime is reported. Orphans appear as `/$OrphanFiles/OrphanFile-<inode> (deleted)`; the name is a TSK placeholder.
- Real kernel deletion zeroes the directory entry, so the file appears as an orphan with size 0.
- A real file name ending in " (deleted)" is misread by the body format; the long-format cross-check exposes this and the entry is marked ambiguous.

## States
allocated, unallocated_name, reallocated_name, ambiguous, uninterpretable. Content recovered is always 0.

## Provenance and versioning
Adapter v3; normalizers v4/v2; schema 6; migration 0009. Old artifact ids and fingerprints of `filesystem_timestamp` are kept; runs become stale with history retained.

## Real vs synthetic coverage
Real: ext2/3/4 images via mke2fs/debugfs, real fls in runc (both seccomp modes), PG16 split roles, real kernel deletion through a loop mount (environment-dependent: needs root and loop mount, skips otherwise). Synthetic and labelled: parser/long-line/cross-check unit tests, fake-backend worker tests, seeded DB for migration tests.

## Limitations and risks
- The second run roughly doubles runtime; its stderr is not stored.
- In-process (unsafe) runs have no cross-check.
- Allocated names do not reveal inode allocation state.
- Orphan detection relies on TSK's placeholder namespace.
- No deletion time, no content recovery, no original name inference.
- GPT, NTFS, FAT, E01/AFF, 4096-byte sectors and logical partitions remain unsupported.
- Rootfs licensing obligations remain open (LICENSE_MATRIX unchanged; same fls binary).
- No production or distribution readiness claim.
