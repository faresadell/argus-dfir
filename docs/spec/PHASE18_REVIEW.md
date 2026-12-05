# Phase 18 review: evidence-store crash consistency and reconciliation (honest ledger)

STATUS OF THIS FILE: "Baseline", "Confirmed defects", "Invariants", "Design", "Crash-window analysis", "Test plan" and "Acceptance criteria" were written and committed BEFORE any implementation change. Sections after "Implementation" are written after the tests ran and contain only what they showed.

## Baseline
Branch feature/phase18-evidence-store-consistency created from feature/phase17-independent-node-recovery at 0bcb136e18875dc9799386261ab3d199f0577fb0 (clean tree; remote Phase 17 head equal; master 18d5239 untouched). The Phase 17 result (1447 tests, 0 failures, 0 skips) is NOT taken as proof for the Phase 18 changes: the complete regression is re-run on the final HEAD.

## Confirmed defects (reproduced on the baseline in a scratch directory before any change)
D1. `EvidenceService.ingest` (service.py, `except BaseException` around register + anchor): when `anchors.append` raises after `register_evidence` committed, the handler calls `store.remove_uncommitted()`. Reproduced: an ENOSPC from the anchor write left an evidence row in state `available`, 0 object files on disk, `verify` -> `missing` (and the item is then quarantined); the caller saw a failed ingest and may retry (duplicate ingestion).
D2. Nothing reconciles the evidence store: a SIGKILL between `store.commit()` and `register_evidence()` leaves `evidence/<uuid>/original` (read-only) with no row, and a kill during staging leaves `incoming/*.part`; the API spool `up-*` files (full upload copies) are never cleaned after a kill. Reproduced for the object directory; the `.part` and `up-*` cases are by code reading (same mechanism: cleanup only in `except` blocks).
The same post-commit-anchor flaw exists at every one of the ~40 `_anchor(...)` call sites (a committed create_case/login/verify/job result can be reported as failed because the anchor file write failed). The fix is therefore central (`_anchor`), not ingest-specific.

## Invariants (what Phase 18 must make true; each is tested)
I1. Hard boundary: after the database transaction that registers evidence has committed, no handler, rollback or reconciler path deletes or moves the referenced object. If a failure's reference status cannot be determined, the object is KEPT (fail closed).
I2. An anchor-write failure after a commit never turns a committed operation into a reported failure and never deletes anything. The pending anchor is durable, visible and recoverable; the system never claims "fully anchored" while an anchor is missing.
I3. The database is the ONLY source of truth for what must be anchored (the chains are in it). A "pending" anchor is a chain entry with no matching anchor line. The local journal (below) only carries the (chain, seq, hash) captured at commit time; it is a replay HINT, verified against the database before it is used, and its loss degrades to detection, never to a wrong anchor.
I4. The store reconciler is read-only by default. Repair needs an explicit flag, is idempotent, audited, and never crosses case boundaries. It never deletes referenced evidence, never reconstructs bytes, quarantines (never deletes) confirmed orphan objects, leaves ambiguous/malformed/uncertain things untouched with a reason, checks the database reference BEFORE any cleanup, and fails closed (no repair at all) when the database cannot be read.
I5. Ownership is validated before touching staging files or API spool files; age or a missing database row alone never authorizes deletion (a live owner is never touched).
I6. Anchor integrity: interior gaps, inconsistent tails, conflicts, duplicates and anchors for unknown chains are DETECTED AND REPORTED. Nothing is anchored automatically or "blessed". Existing chain verification is not weakened (`ChainReport.ok` semantics unchanged; gaps are added as notes and as reconciler findings).
I7. A restored (database, object store, anchor log) set is checked as one logical set; every mismatch is reported under its own distinct code (missing bytes, orphan objects, hash mismatch, anchor tail lag, interior gap, conflict, anchored entry missing, anchor log missing); a mismatched set is never reported consistent.
I8. Retention (14 days, `ARGUS_STORE_QUARANTINE_DAYS`, 1..365) applies only to confirmed orphan objects, never overrides a reference check (re-checked against the database immediately before any purge), and never touches active, ambiguous or referenced data.

## Design (smallest changes that satisfy the invariants)
1. `ingest`: the evidence id is allocated BEFORE staging; after `register_evidence` returns, the object is out of every cleanup path (I1). If `register_evidence` raises, the handler asks the database whether the row exists (`get_evidence`): row present -> keep and re-raise nothing destructive (the commit happened, the caller gets the record); row absent -> the object this call created is removed (it was never registered; same behavior as before); lookup fails -> KEEP and re-raise (the reconciler classifies it later). `_anchor` then runs outside any cleanup scope.
2. `EvidenceService._anchor`: an `OSError` from the anchor file no longer propagates after the commit. The tuples are appended to `data/anchor-pending.jsonl` (flock + fsync) and logged at ERROR; if even the journal cannot be written the tuples stay only in the in-memory pending list and the database-derived detection (I3) remains. `ingest` still returns the `EvidenceRecord` (no public API/CLI change; anchor status is visible through `svc.anchor_status()`, the chain-verification notes and the reconciler). Other exceptions (invalid chain name) still propagate.
3. Pending-anchor replay is EXPLICIT (`storecheck --repair --retry-anchors`), never automatic: for each journal line the database entry at (chain, seq) must equal the journaled hash and its chain must verify; an existing anchor with the same hash acknowledges the line, a different hash is a conflict (reported, line kept). The replay appends the anchor line that the failed call would have appended; it never derives anchors from database reads alone.
4. Ownership for in-flight ingest: `incoming/<token>.intent` (host, boot id, PID namespace, pid, start time from Phase 17 `owner.py`, plus the allocated evidence id) is written before staging and removed after registration or confirmed failure. The API spool file gets a `up-*.owner` sidecar of the same format, removed with the spool file.
5. `argus_core/storecheck.py` (`python -m argus_core.storecheck`): `check()` (read-only) classifies DB->store (missing bytes, size mismatch, optional full hash check `--verify-hashes`, unreadable, bad path), store->DB (orphan with a dead intent = repairable; live intent = in progress; no intent = unowned, reported only; malformed entries), staging/spool files (dead owner = repairable; live/none = left), the quarantine, pending journal, and all anchor chains (audit and custody-<id>) through `anchors.analyze()`. `repair()` (explicit flag) quarantines confirmed orphan objects to `store/quarantine/<id>.<ts>/` with QUARANTINE.json, deletes dead-owner staging/spool files and stale intents, purges expired quarantine entries (after the reference re-check), optionally replays pending anchors, and audits every action in the audit chain (`store_*`, actor `store-reconciler:<host>`: "started" entry before the action, "done" entry after).
6. Exit status: 0 consistent, 1 findings (anything above `info`), 2 cannot determine (database unreadable, bad usage: no repair is attempted).
7. No migration, no new dependency, no new grants. One read-only repository method (`all_evidence`, plain SELECT on `evidence_items`, already granted to both roles) is added to both repositories (shared SQL).

## Crash-window analysis (what is closed, what is not)
| Window | After a SIGKILL here | Outcome |
|---|---|---|
| during staging | `.part` + live-then-dead intent | repair deletes both (dead owner); read-only check lists it |
| mkdir done, before rename | empty `evidence/<id>/` + dead intent | orphan (empty): quarantined by repair |
| after rename, before registration | object, no row, dead intent | orphan: quarantined by repair; nothing is lost because the source is still with the caller |
| after registration, before anchor | row + bytes, entry newer than the last anchor | tail lag: DETECTED (warning); NOT recoverable automatically because no journal line exists yet (the process died before it could write one). Recovery needs an operator decision and is out of scope (documented limitation) |
| anchor failed (OSError), journal written | row + bytes + journal line | replay on explicit request (verified against the database) |
| anchor failed, journal write failed too | row + bytes, in-memory list only | gap DETECTED; lost on process exit (documented limitation) |
| replay: anchor written, journal not yet rewritten | anchor + journal line | next replay sees the same hash and acknowledges (idempotent) |
Not closed: power loss / fsync durability of the rename (the file and `objects/` are fsynced; the cross-directory rename is not separately fsynced), orphan objects created by pre-Phase-18 crashes (no intent -> unowned, reported only), several hosts sharing a store.

## Test plan (REAL = real OS process/SIGKILL, SIMULATED = injected failure)
- REAL SIGKILL of an ingesting process (tests/isolation/mp_ingest_main.py, test-only) at: during staging; inside the rename (object dir created, file not moved); right after the rename; right after the registration; right after the anchor. After each: the reconciler classifies every leftover, every committed row still has its bytes, repair is idempotent and re-runnable after its own SIGKILL (real).
- SIMULATED: ENOSPC from the anchor write after a successful registration (regression for D1; also for a non-ingest operation), journal write failure, database unreadable for the reconciler (SQLite: unusable data dir/locked; PG: role LOGIN withdrawn), clock for retention (manifest timestamp rewritten).
- Reconciler: read-only default (tree byte-identical after `check`), repair idempotency, interruption mid-repair, active-upload protection (a live ingest and a live API spool owner are untouched), ambiguous ownership (no intent, malformed intent, other host/PID namespace), cross-case isolation (other case's evidence untouched, hash and custody chain), quarantine retention and the pre-purge reference re-check, fail-closed without a database.
- Restore as one logical set (SQLite file copy; PostgreSQL pg_dump/pg_restore): consistent set reports consistent; DB newer than store (missing bytes); store newer than DB (orphans); bytes altered (hash mismatch); anchors older than DB (tail lag); an anchor missing in the middle (interior gap); anchors newer than DB (anchored entry missing); anchor log absent; anchor hash conflict. Each has its own distinct code.
- Backends: SQLite and PostgreSQL 16 with split roles for the ingest, reconciler and restore groups. Regression: targeted groups first, then the complete suite with `ARGUS_REQUIRE_POSTGRES=1` on the exact final HEAD.

## Acceptance criteria
1. D1 reproduction passes (row `available`, bytes present, `verify` = match, the caller receives the record, the anchor is pending and visible, replay anchors it).
2. At each real kill point every discovered leftover is classified or left untouched with a stated reason; zero committed rows lose bytes; zero unclassified orphans for Phase 18-created artefacts.
3. Check never writes; repair never deletes referenced evidence or touches a live owner; both are idempotent; fail closed without a database.
4. All restore-mismatch types are detected under distinct codes and none yields `consistent`.
5. No new migration, dependency, grant or privilege (verified by diff); existing tests are not weakened (any deliberate assertion change is listed).
6. Complete regression on the exact final HEAD: 0 failures, 0 errors, 0 skips; remote HEAD equals local HEAD; master untouched; no merge/rebase/PR; no production-readiness claim.

## Implementation (as built)
Files: `store.py` (intent records, discard/release, quarantine_object, purge_quarantine, write_owner_record), `anchors.py` (pending journal, `analyze`), `service.py` (hard post-registration boundary, `_abandon_ingest`, `_anchor`, `anchor_status`, interior-gap note in `_report`), `storecheck.py` (new reconciler + CLI), `sandbox/owner.py` (`write_to`, `read_file`), `repository_sql.py`/`repository_api.py` (read-only `all_evidence`), `services/api/argus_api/app.py` (upload spool owner sidecar). Tests: `tests/worker/test_store_consistency.py` (44 tests, SQLite; PG16 split-role variants via test_worker_postgres.py: 132 total), `tests/isolation/test_store_crash.py` and `test_store_crash_pg.py` (14 + 14 real-process tests). No migration, dependency or grant change; no existing test modified.

## Defects found while building (all fixed, covered by tests)
1. A torn journal line swallowed the next appended entry (newline repair in `journal_add`).
2. Repairing an orphan removed the intent that its `.part` still needed, leaving the `.part` unowned (found by the real pre_rename kill test).
3. Two product-code imports (`socket` in storecheck, `argus_core.sandbox` in the API) tripped the existing no-network / no-execution guard tests; the product code was changed, the tests were not.

## Results (full regression, ARGUS_REQUIRE_POSTGRES=1, measured on 6fd054f; code-identical to the final docs-only HEAD, which was re-run, see the final report)
| group | tests | result | seconds |
|---|---|---|---|
| unit | 200 | OK | 4 |
| integration | 264 | OK | 158 |
| security | 70 | OK | 11 |
| isolation | 307 | OK | 2126 |
| worker | 392 | OK | 470 |
| graph | 277 | OK | 755 |
| e2e | 18 | OK | 22 |
| api | 79 | OK | 262 |
| total | 1607 | 0 failures, 0 errors, 0 skips | 3808 |

## Real vs simulated crash coverage
REAL (SIGKILL of an OS process, SQLite and PG16 split roles): staging, pre-rename, post-rename, post-registration, post-anchor, mid-anchor; reconciler killed after its audit-started entry and after the quarantine rename; real database outage for PG. SIMULATED: ENOSPC on the anchor write, journal write failure, clock for retention, restore mismatches (constructed by copying/altering stores, SQLite backup API and pg_dump/pg_restore).

## Limitations (not production-ready)
Crash between registration and the journal write: detected as tail lag, not auto-recoverable. Journal write failure: in-memory only. Legacy pre-Phase-18 orphans (no intent): reported, never acted on. Power-loss durability of the cross-directory rename is untested. Single host only; several hosts sharing a store untested. Restore validation of bytes requires `--verify-hashes`. No production-readiness claim.
