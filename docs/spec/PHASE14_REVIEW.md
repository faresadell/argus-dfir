# Phase 14 review: forensic timeline and cross-artifact correlation (honest ledger)

## Baseline
Branch feature/phase13-filesystem-metadata-forensics at 178894b, clean, remote equal. The Phase 13 regression ran on exactly that HEAD with the tree clean: unit 165, integration 264, security 70, isolation 165, worker 220, graph 241, e2e 18, api 74 = 1217 tests, 0 failures, 0 skips, every group exit status 0 (1804 s). Discrepancy in the brief: graph schema is 6, not 5.

## What already existed (reused, not duplicated)
`graph/timeutil.py` (basis model), `graph/timeline.py` v1 (UTC order, `unanchored` section), freshness, rules, report correlations, `get_provenance` (run -> job). Phase 14 extends these; there is no parallel pipeline.

## Decisions
- No migration: nothing new has to be stored; entity/relationship types are free text. Versioning is carried by `rule_versions` (timeline 2, two new rules) so older runs become stale and are kept.
- Interpretation is explicit per entry; nothing is dated by guess. Resolution is derived from the recorded text only.
- Correlation is limited to exact keys inside one run/evidence (listing identity) and to an exact partition start sector with an optional recorded partition artifact id. Names, sizes, nearby times and directories never relate artifacts. No relationships and no scores were added.
- Bounded memory: only timeline candidates are loaded and requests above 250000 are refused; freshness of the rest is judged from grouped heads. `history_omitted` keeps its meaning (all hidden artifacts).
- A bug fixed on the way: `start`/`end` were compared as text, so a bound without fraction (`...:00Z`) mis-ordered against stored `...:00.000000Z` at the boundary; bounds are now canonicalised.

## Interface changes that required test edits (security invariants kept)
test_api_graph (key set of the timeline response grew), test_graph_sleuthkit (undated section now lists `filesystem_entry` as `no_time_attributed`; the assertion that no real time is undated is kept).

## Real vs synthetic coverage
Real: mmls + fls_partition through the real worker and HTTP on a real MBR image (SQLite and PostgreSQL 16 split roles), real ext4 images and real fls for timeline, identity, Phase 13 -> 14 staleness, failed recomputation. Synthetic (labelled): tests/unit/test_timeline_v2.py builds artifacts directly to exercise offsets, timezone-less, invalid, ties, paging, malformed bounds and rule edge cases; the "Phase 13 server" is simulated by patching rule versions, not by a restored Phase 13 database (there is no schema change to migrate).

## Known limitations and risks
- Phase 13 gap retained here; CLOSED in Phase 15 (tests/isolation/test_worker_reliability.py, see PHASE15_REVIEW.md). The execution path did not change in Phase 14.
- (Closed in Phase 15 for the timeline endpoint: see PHASE15_REVIEW.md.) The timeline scanned all timeline candidates of a case in memory up to 250000; there was no SQL-side ordering or keyset paging, and offset paging over a changing graph can shift between requests (still true for offset paging).
- Only fls (ext2/3/4), ExifTool and qpdf produce timed artifacts today; process/network/host-event rules are exercised only on synthetic data.
- A rerun of mmls with a changed normalizer version changes disk_partition artifact ids; entries recording the old id are then reported "not associated" until re-listed.
- Time zones are never inferred; cross-source clock skew is not modelled. No claim of causation or of a deletion time is made anywhere.
- GPT, NTFS, FAT, E01/AFF, 4096-byte sectors and logical partitions remain unsupported. Licensing of the rootfs is unchanged and open. Not production-ready.
