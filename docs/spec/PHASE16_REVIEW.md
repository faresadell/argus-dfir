# Phase 16 review: multi-process worker reliability and crash recovery (honest ledger)

STATUS OF THIS FILE: written in stages. The sections "Scope", "Gap map" and "Acceptance criteria" were fixed BEFORE any code change; results sections are completed at the end and only contain what the tests actually showed.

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
