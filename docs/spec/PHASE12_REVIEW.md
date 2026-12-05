# Phase 12 review: partition-aware filesystem forensics (honest ledger)

## Baseline
Branch feature/phase11-filesystem-forensics at 39180d1, run on a clean git worktree: unit 164, integration 229, security 70, isolation 143, worker 202, graph 229, e2e 18, api 68 = 1123 tests, 0 failures, 0 skips, every group exit status 0.

## Design decisions
- Offset semantics measured: `fls -o` = sectors of `-b` (default 512). The tool is run on an extracted view instead, so no offset reaches a command line.
- The artifact is a request. The worker re-reads the MBR of the verified copy and re-checks bounds, overlap, type 0x83 and the ext magic.
- Rejections are structured codes (docs/spec/ANALYSIS.md), audited, and create no artifacts.
- Migration 0008 stores the input in an append-only table with composite foreign keys (same case and evidence, type `disk_partition`).

## Not done / risks
GPT, logical partitions, NTFS/FAT, E01/AFF, 4096-byte sectors, multi-partition jobs, content hashing. Licensing/distribution obligations of the rootfs remain open (docs/LICENSE_MATRIX.md). Fixture MBRs are synthetic. Final regression: recorded in the final report from the final HEAD.
