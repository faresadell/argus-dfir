# Phase 16 review: multi-process worker reliability and crash recovery (honest ledger)

STATUS OF THIS FILE: "Scope", "Gap map" and "Acceptance criteria" were written and committed (f6bbe8d) BEFORE any code change; everything below "Findings" was written after the tests ran and contains only what they showed.

## Baseline
Branch feature/phase15-reliability-scalability at a263f90cb90c544d0f14a434357942730f03d76c (clean, remote equal, master 18d5239 untouched, ancestry dfb4cf0 -> a263f90 verified). Regression at that HEAD: 1319 tests, 0 failures, 0 skips. Work branch: feature/phase16-multiprocess-reliability.

## Scope
Phase 15 proved queue/worker/runc behaviour with THREADS of one Python process. Phase 16 validates the same properties with independent OS processes (the real `python -m argus_worker run` entry point where no fault injection is needed), real database coordination (SQLite file shared by processes; PostgreSQL 16 with split API/worker roles), real runc and real Sleuth Kit. The worker architecture is not redesigned; code changes are made only where a test demonstrates a defect.

## Gap map (failure mode -> component -> what existed -> what is added)
| # | Failure mode | Component | Existing coverage | Phase 16 |
|---|---|---|---|---|
| 1 | N worker processes claim the same queue; each job runs exactly once | repository claim under advisory lock / BEGIN IMMEDIATE | PG: repo-level claim loops in child processes (tests/worker/test_postgres_queue.py, no real worker, no runc); SQLite: threads only | real worker processes + runc, SQLite and PG split roles |
| 2 | Same-evidence submissions from separate processes dedup to one job | submit_job | threads (Phase 15) | separate submitting processes |
| 3 | Cross-case/evidence/partition isolation under process concurrency | worker, raw store | threads | separate processes, hash/provenance checks |
| 4 | SIGKILL of a worker owning a job (incl. a LIVE container) | lease expiry; runc backend cleanup in `finally` | repo-level kill after claim only (PG); in-process simulated death | real SIGKILL during a real container run; container/bundle/workspace afterwards; recovery by another process |
| 5 | Stale worker (paused, SIGSTOP) resumes after losing its lease and tries to heartbeat/commit | `_holder` lease check | thread-level `LeaseLostError` unit tests | real stopped process resumed after takeover; same worker id after restart |
| 6 | Graceful stop (SIGTERM/SIGINT) of a real worker mid-job | signal handler, `stop` event | thread: `stop.set()` | real signal to a real process |
| 7 | Cancellation while another process runs the job | heartbeat sees cancel_requested | thread | cross-process |
| 8 | Bounded retries across processes (crash loops) | `max_attempts`, backoff | single worker | repeated process kills |
| 9 | Temporary dependency failure (database unavailable) and recovery | worker loop, heartbeat | none for a real process | PG connection drop / SQLite lock held by another process |
| 10 | Queue behaviour under a controlled workload with bounded concurrency | claim ordering, max_queued | none | N jobs, M processes |
| 11 | Evidence integrity, previous results preserved, cleanup after all of the above | worker verify, raw store | per-scenario in Phase 15 | repeated here for forced termination |
Not covered by design: OOM/cgroup kills, kernel resource exhaustion, rootless runc, multi-host, power loss.

## Acceptance criteria
1. Every row 1-11 above has at least one deterministic test with real OS processes, or an explicit "not covered" entry with the reason.
2. No test passes by sleeping for a guessed duration: waits poll observable state (job state in the database, process presence, file existence) with a generous upper bound, and assertions do not depend on which process wins a race, only on the invariants.
3. Zero failures and zero skips in the complete regression on the final HEAD; exact commit, per-group counts and exit statuses reported.
4. Any code change is justified by a failing test that is kept as a regression test.
5. master untouched; no merge/rebase/PR; no production-readiness claim.

## Findings (what the real-process tests demonstrated; the first run, BEFORE any code change)
Run against the unchanged Phase 15 code, 4 of 13 new scenarios failed. Each is a real defect, not a test artefact:
1. **Orphan container after SIGKILL of a worker** (rootful runc): the container kept running (the worker was the only enforcer of the wall-clock timeout; the `finally` that deletes the container never ran), its sandbox bundle `state/job-*` stayed, and so did the worker's job workspace (a private copy of the evidence). Observed first in an exploratory run (a hung tool still alive 3 s after the kill; it would have run until its own end).
2. **Workspace of a killed worker left behind** also when the kill happened right before or right after the result transaction (the existing sweep is age-gated, 1 h by default).
3. **Stale attempt with the SAME worker id could commit over the newer attempt.** The lease check compared only the worker id, the job state and the lease time. A worker restarted with a fixed `ARGUS_WORKER_ID`, or a paused process resumed after another process (same id) re-claimed the job, passed the check and recorded attempt 1's result while attempt 2 was running. With the default id (`host-pid`) this cannot happen; with a fixed id it could.
No defect was found in: claiming (each job claimed once by 3 processes), dedup across client processes, lease expiry recovery with different ids, cancel, graceful stop, bounded attempts, database outage handling.

## Changes (minimal; no architecture change, no migration, no new dependency)
- `argus_core/sandbox/owner.py` (new): ownership record {host, pid, /proc start time} written into every sandbox bundle dir (`state/job-*/owner`, plus the container id) and every worker job workspace (`work/job-*/owner`). A directory is reclaimable only if its owner is PROVABLY dead on this host (process absent, zombie, or pid reused with another start time). Records of other hosts, missing/malformed records and symlinks are never touched; the container id from the record must match `argus-<16 hex>` before any runc command is issued with it.
- `RuncBackend.reap_orphans()` (kill + `delete --force` + remove the bundle) and `Worker.reap_dead_owners()` (also removes dead-owner workspaces); called before every claim (throttled to once per 5 s). Result: leftovers of a killed worker are reclaimed by the next worker cycle on the host, bounded by the poll interval, not by the container's own end.
- Attempt fencing: `heartbeat_job`, `release_job`, `fail_job`, `finish_cancelled` accept an optional `attempt`; `record_job_result` is fenced by `provenance.attempt`. A mismatch is a lost lease. The worker passes its attempt everywhere. Callers that pass nothing behave exactly as before.
Not changed: timeline (Phase 15), graph, API contracts, the job state machine, the migrations (no migration), isolation settings.

## Threat and failure model (what the tests assume and cover)
Worker process killed (SIGKILL) at: mid-execution with a live container, right after claim, between raw-file write and result transaction, right after the result transaction; worker paused (SIGSTOP) and resumed after takeover (different id and same id); SIGTERM; API cancel while another process executes; crash loop; database unavailable for seconds (SQLite write lock held by another process; PG role login withdrawn and sessions terminated); identical submissions from separate processes; cross-case/evidence isolation under concurrency. The fault injection exists only in tests/isolation/mp_worker_main.py (hung tool via a `perl` process inside the real sandbox, self-inflicted SIGKILL/SIGSTOP at one lifecycle point) and is selected by an environment variable that the product entry point does not read.

## Test matrix and results (targeted runs; full regression numbers are in the last section)
| gap # | scenario (tests/isolation/test_multiprocess_reliability.py; PG: ..._pg.py) | SQLite denylist | SQLite allowlist | PG16 split roles |
|---|---|---|---|---|
| 1,3,10 | 3 real CLI worker processes, 9 jobs on 9 evidence items: every job claimed once (events queued/running/succeeded), one run each, own results only, per-process jobs never overlap, hashes unchanged, nothing left | pass | pass | pass |
| 1,D | 2 processes hold 2 real containers at the same time; each enforces its own 8 s timeout; partial output kept | pass | pass | pass |
| 2,3 | 5 identical submissions from 5 separate client processes -> 1 job; other case -> other job; other user refused; 1 run each | pass | - | pass |
| 4 | SIGKILL with a live container: recovered by another process (attempt 2, after the 15 s lease), no run from the dead attempt, container/bundle/workspace/tool process reclaimed | pass | pass | pass |
| 4 | die right after claim / before result transaction / after result transaction | pass | - | pass |
| 5 | paused stale worker (other id) resumes: refused, 0 extra runs, raw files discarded | pass | - | pass |
| 5 | paused stale worker with the SAME id while attempt 2 runs: refused | pass | - | pass |
| 6 | SIGTERM: exit 0, job released with reason worker_shutdown, container gone, another process finishes (attempt 2) | pass | pass | pass |
| 7 | API cancel while another process executes: container stopped, no run, worker survives | pass | - | pass |
| 8 | crash loop (max_attempts 2): exactly 2 claims, then failed `lease_expired_max_attempts` | pass | - | pass |
| 9 | database unavailable for seconds: job completes once, one run | pass | - | pass |
Unit/logic tests (new): tests/unit/test_sandbox_owner.py (10, scripted `runc` stand-in: they check WHICH directories are reclaimed, not that a container stops), tests/worker/test_worker_fencing.py (3; fencing refused on all five operations; also on PG16 and split roles through test_worker_postgres*.py). The fencing tests were verified to FAIL without the fix (mutation check). Targeted counts: SQLite 17 + PG 13 multi-process scenarios, 10 + 3 (+PG copies) unit/logic tests.

## Guarantees established (each by the tests above, on the stated databases)
- A job is claimed by exactly one worker process at a time; N processes never run the same job concurrently; a process runs one job at a time.
- Concurrent identical submissions from separate processes yield one job; nothing is shared across cases.
- A job abandoned by a killed process is requeued only after its lease expires (15 s minimum), recovered by another process, attempts are bounded by `max_attempts`, and the dead attempt records no run.
- A resumed stale worker, also under the same worker id, cannot record a result, heartbeat, release, fail or cancel an attempt it no longer owns.
- After a killed worker, the next worker cycle on that host reclaims its container, bundle and workspace; no tool process remains.
- Terminal states are never changed by a later crash; the first valid result is never overwritten; evidence hashes were unchanged in every scenario.
- A temporary database outage of a few seconds did not duplicate or lose the job.

## Known limitations and explicitly UNTESTED
- Reclaiming is by another worker process on the SAME host sharing the state/work directories; a dead worker on another host is never judged (its leftovers wait for the age-gated sweep). If no worker ever runs again on that host, nothing is reclaimed.
- Between the kill and the next reap cycle the orphan container runs without a timeout (bounded by the 5 s throttle plus the poll interval of a live worker, but unbounded if none is alive). The container's own CPU/memory/pids limits still apply (Phase 8-11 controls).
- A raw output directory written before a crash stays until the age-gated sweep (1 h default): tested as "orphan exists, never attached, retry makes a new run".
- Lease recovery latency is the lease (15 s minimum, 60 s default) plus back-off; nothing faster is claimed.
- NOT tested: OOM kills and cgroup memory exhaustion, kernel resource exhaustion (pids, fds, disk full), rootless runc, user-namespaced mode here, several hosts or a shared network filesystem, power loss / fsync durability, database failover or replicas, more than 3 worker processes, more than 9 jobs, long outages (minutes), clock skew between hosts (leases use the service clock of the process that writes them), `kill -9` of the database. Thread-based tests from Phase 15 are not used as evidence for any of the above.
- Timing: recovery tests wait for real 15 s leases and poll state with 90-120 s upper bounds; they assert invariants, not who wins a race. The negative check "a succeeded job is not requeued" waits 21 s: it can only prove the absence of a requeue within that window.
- Performance: no throughput claim is made. The suites took 332 s (SQLite, 17 scenarios) and 286 s (PG, 13 scenarios) wall clock on one VM, dominated by 15 s leases and 8-10 s hung-tool timeouts; that is test duration, not system performance.
- Not production-ready.

## Final Git state and regression
Branch feature/phase16-multiprocess-reliability, created from feature/phase15-reliability-scalability at a263f90cb90c544d0f14a434357942730f03d76c (baseline 1319 tests, 0 failures, 0 skips). master 18d5239 untouched; no merge, rebase or PR.
Complete regression on commit a2ae26a4f49e3d5c87da7ef77991c9be245a02ac (all code and tests of this phase; the only later change is this section), `python3 -I -m unittest discover -s tests/<group> -p "test_*.py" -v` per group, all exit status 0, 4038 s in total:
unit 191, integration 264, security 70, isolation 240, worker 227, graph 277, e2e 18, api 79 = 1366 tests (baseline 1319 + 47), 0 failures, 0 errors, 0 skips.
Because a commit cannot contain its own hash and this section was added after that run, the regression was run AGAIN on the final HEAD (the commit that adds this section); its result is stated in the final report, not here.


## Update (Phase 17)
The limitation "the orphan reaper only runs inside another job-processing worker" no longer holds as of Phase 17: a stand-alone reconciler does the reclamation with no worker alive, with stricter identity checks (boot id, PID namespace) and bundle validation before any kill. See docs/spec/PHASE17_REVIEW.md. This file is otherwise unchanged.
