# Phase 15 review: execution reliability, concurrency and timeline scalability (honest ledger)

## Baseline
Branch feature/phase14-forensic-timeline at dfb4cf0 (clean, remote equal; master 18d5239 untouched). The baseline regression is the Phase 14 final run on this identical HEAD: unit 181, integration 264, security 70, isolation 165, worker 220, graph 253, e2e 18, api 77 = 1248 tests, 0 failures, 0 skips (2051 s). Phase 15 work is on feature/phase15-reliability-scalability.

## A. Execution reliability (real worker + real runc + real Sleuth Kit)
Tests: tests/isolation/test_worker_reliability.py (denylist and allowlist seccomp, SQLite) and test_worker_reliability_pg.py (PostgreSQL 16, split API/worker roles, denylist). 15 scenarios per variant; details of what is real vs test double in WORKER.md section 16.
- Concurrency / dedup semantics (explicit): one active job per (evidence, tool, partition artifact) under an advisory lock; concurrent identical submissions share one job; racing workers run it once; a finished job is never reopened (a new submission = new job + new run, old raw outputs untouched); no deduplication across evidence, case or partition.
- Timeout / cancel / cleanup: first-pass and second-pass timeouts are bounded (the configured value, not shortened) and kill the container; partial output is stored verbatim; the job fails (first pass) or succeeds with cross-check `not_available` and quality `uncertain` (second pass). Cancel and worker shutdown kill the container; no container, process, workspace or bundle is left after any scenario. Sweeping never touches a live job's workspace.
- Retry: infrastructure failures retry with back-off up to `max_attempts` = 3, then the job fails; no run row and no orphan raw file after raw-store quota exhaustion. A lease-expired job from a dead worker finishes elsewhere (attempt 2).
- Integrity: evidence hash before/after/in the store equal in every scenario. A failed re-analysis never removes the earlier valid graph/timeline entries (same artifact ids and fingerprints; entries stay `current`; recomputation notes the failed run as not used).
- Finding while writing the tests: no product defect was found in the execution path; the failures encountered were wrong test assumptions (heartbeat events in the job history, version-probe executions counted as tool runs, freshness of a failed run: a run that produced no observations does not make the graph stale). No worker/backend code was changed for Objective A.
- Not shown: several worker OS processes (threads of one process were used), >3 concurrent jobs, kernel resource exhaustion/OOM of the second pass, rootless runc, other hosts, power loss. The hung execution is a `perl` stand-in inside the real sandbox, not a hung `fls`.

## B. Bounded timeline
Strategy: SQL-level visibility predicate (`Freshness.visible_sql`), SQL filtering/ordering, keyset cursor (utc, artifact id) / (evidence id, interpretation, artifact id), page-bounded materialization, COUNT-based totals. Cursor semantics and guarantees: API.md "Phase 15 additions". No snapshot is promised (and none is implemented). Offset paging is kept for compatibility and can shift under concurrent changes.
Tests (graph group, SQLite + PG16 incl. split roles; api group over HTTP, SQLite + PG split): equivalence with the in-memory reference on a synthetic mix (stale, superseded, omitted history), equal-timestamp ordering, cursor walk without gaps/repeats, behaviour under insert/removal/supersession, invalid/tampered/oversize/mismatched cursors, cross-case and cross-role authorization, page-bounded materialization, real HTTP over real partition output.

### Measurements
Dataset: SYNTHETIC, deterministic (tests/support_timeline_data.py, seed 15): 4 evidence items in one case, about 70% dated / 30% undated rows, every 20th row outdated (normalizer-version stale), timestamps nearly all distinct. Harness: tests/perf/measure_timeline.py (outside the regression groups). Elapsed = median of 5 wall-clock service calls (`graph_timeline`, page limit 200 per section, includes SQL, counts and shaping). Peak = tracemalloc Python allocation (does not include SQLite/libpq memory); RSS = process peak. One Firecracker VM, a single run, no controlled load: indicative only, not a benchmark, not a guarantee, not real tool output.

| backend | rows | strategy | elapsed (s) | peak Py alloc (MiB) | RSS (MiB) |
|---|---|---|---|---|---|
| SQLite, Phase 14 code | 20,000 | first page, limit 200 | 24.9 | 55.4 | 194 |
| SQLite, Phase 15 | 20,000 | first page, limit 200 | 0.26 | 1.2 | 66 |
| SQLite, Phase 15 | 100,000 | first page | 1.01 | 1.2 | 88 |
| SQLite, Phase 15 | 500,000 | first page | 4.22 | 1.2 | 88 |
| SQLite, Phase 15 | 500,000 | offset 100000 / same position by cursor | 6.98 / 4.38 | 1.1 | 88 |
| PG16, Phase 15 | 100,000 | first page | 1.37 | 1.3 | 86 |
| PG16, Phase 15 | 200,000 | first page | 2.51 | 1.3 | 87 |
| PG16 split roles | 200,000 | first page | 1.79 | 1.1 | 89 |
Other queries (one evidence, history included, one-day window, undated section) are in the same range or faster; the full per-query JSON lines were produced by the harness (not committed). Reading: per-request memory is flat in the page size; elapsed time grows roughly linearly with rows (about 8 µs/row on SQLite, 10-12 µs/row on PG here) because the totals and `same_instant_count` scan the case's candidates. Phase 14 at 20k rows was dominated by loading all candidates into Python. Phase 14 was only measured at 20k (its cost at 100k+ would be far larger and was not measured). PG at 500k and Phase 14 on PG were not measured.
Decision: no migration and no new index. The measurements show a linear scan cost but no demonstrated need that an index would remove (the counts must touch every candidate); an expression index was neither built nor evaluated, so its benefit is unknown.

## Resource limits and what is still unbounded
Per request: page size (max 1000 per section), offset max 100000, cursor 700 characters. Still unbounded: `totals` COUNT scans (time linear in candidates), `Freshness` input digest per request, report generation (`build_correlations` loads all case artifacts), graph computation.

## DB / consistency review
Queue claims use the existing advisory lock and append-only events; nothing changed. Timeline reads run at the DB's default isolation per statement, so a page's rows and its totals come from separate statements and can disagree if the graph changes in between (documented). No new grants or tables.

## Unverifiable / not run
Production-scale data, real multi-process/multi-host workers, PG at 500k, Phase 14 comparison beyond 20k rows, a concurrent-writer load test of cursor pages (insert/removal behaviour is tested deterministically, not under real contention), rootless runc. Not production-ready.
