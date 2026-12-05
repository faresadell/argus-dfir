# Phase 17 review: independent node recovery and orphan reconciliation (honest ledger)

STATUS OF THIS FILE: "Baseline", "Scope", "Constraint analysis" and "Acceptance criteria" were written and committed BEFORE any implementation change. Sections after "Implementation" are written after the tests ran and contain only what they showed.

## Baseline
Branch feature/phase16-multiprocess-reliability at 8392bd51765407cb81b8ebf706efbf3494499b41 (clean tree, remote equal, ancestry a263f90 -> 8392bd5 verified, master 18d5239 untouched). Baseline regression = the Phase 16 final run on this identical HEAD: unit 191, integration 264, security 70, isolation 240, worker 227, graph 277, e2e 18, api 79 = 1366 tests, 0 failures, 0 skips (4213 s). Work branch: feature/phase17-independent-node-recovery.

## Scope (what Phase 17 closes, from the Phase 16 limitation list)
| Phase 16 limitation | Phase 17 |
|---|---|
| An orphan container survives if no other job-processing worker runs on the host | a node-local reconciler (`python -m argus_worker reconcile`), a separate process that processes no jobs, reclaims leftovers of dead owners on its own; also run once before the worker starts |
| Cleanup is host-local | stays host-local BY DESIGN: ownership records carry host, boot id and PID-namespace identity; a record of another host/boot/namespace is never acted on (reported as ambiguous). No cross-host control is introduced |
| Raw output of a crashed attempt waits for the 1 h age-gated sweep | dead-owner raw directories that no database row references are moved at once into a retained quarantine (not deleted), then purged after a documented retention |
| Multi-host and power-loss recovery untested | reboot recovery is made deterministic by the boot id (all owners of a previous boot are provably dead); a real reboot cannot be performed here, so it is tested as a SIMULATED reboot (labelled). Multi-host remains untested and unsupported |

Out of scope: timeline/graph changes, new migrations, new dependencies, cross-host process control, changes to runc isolation, anything that moves job state from the reconciler (job state stays owned by the lease/fencing logic).

## Constraint analysis (is a standalone supervisor possible with the current architecture?)
Yes, without architectural change. All per-attempt resources already live in node-local directories (`state/job-*` sandbox bundles, `work/job-*` workspaces, `raw/<run_id>`), carry (Phase 16) ownership records, and runc keeps its container table under `state/root`. The job state machine, lease expiry and attempt fencing are database-side and stay the only authority on job state: the reconciler never touches job state, so it cannot race the lease logic. The worker database role already has the grants the reconciler needs (SELECT on runs/raw-output rows, INSERT on the audit chain), so no new grant and no migration.
Smallest changes that ARE needed (each justified by a Phase 16 weakness):
1. The Phase 16 liveness test (host + pid + start time) is wrong across PID namespaces: a reconciler outside a worker's PID namespace would see the worker's pid as absent and reclaim a LIVE attempt. Records therefore also carry boot id and PID-namespace id; a different namespace on the same boot is AMBIGUOUS (never touched).
2. A directory without an ownership record can arise (crash between mkdtemp and record write, or a cleanup that removed the record first and stopped) and would never be reclaimable. Directories are created already holding their record (atomic rename) and the record is the LAST thing removed.
3. `runc kill <cid>` with a container id read from a file is only safe if the container really belongs to that directory: the container's bundle path reported by runc must equal the directory being reclaimed.
4. Raw output needs the same ownership record to be reclaimable before the age gate, and unreferenced raw output of a dead attempt is kept (quarantine) rather than deleted.

## Resource ownership model and lifecycle states (design fixed before implementation)
Resource classes: R1 runc container, R2 sandbox bundle `state/job-*`, R3 job workspace `work/job-*`, R4 raw output `raw/<run_id>`, R5 quarantine `raw/.quarantine/*`. Never touched by reconciliation: evidence store, anchors, database rows, anything without a valid record, anything outside these directories, symlinks.
Classification of an ownership record: ALIVE (same host, same boot, same PID namespace or legacy record, process exists with the recorded start time) / DEAD (same host and process gone, zombie or different start time; OR a different boot id: nothing survives a reboot) / AMBIGUOUS (other host, other PID namespace on the same boot, malformed, missing, unreadable). Only DEAD is acted on.
Lifecycle: ACTIVE (owner ALIVE: untouched) -> COMPLETED (committed; R4 referenced and kept; R2/R3 removed by the worker's own cleanup) | FAILED/CANCELLED (same; R4 kept when a run row exists, absent otherwise) | INTERRUPTED (owner DEAD: R1 killed after bundle validation, R2/R3 removed, R4 unreferenced -> quarantined, R4 referenced -> kept) | AMBIGUOUS (reported, left for the existing age-gated workspace sweep; never killed).
Retention: R2/R3 contain only a private copy of evidence and temporary files (no forensic value; the evidence source is never touched): removed on DEAD. R4 unreferenced from a dead attempt: quarantined with a manifest, purged after the quarantine retention (default 14 days, `ARGUS_WORKER_QUARANTINE_DAYS`, 1..365), which is LONGER than the previous behaviour (deleted after 1 h by the sweep); no retention was shortened.
Interrupted reconciliation resumes: every step is idempotent (`runc delete --force` of a missing container is a no-op; the record is removed last; quarantine moves are atomic renames; the journal entry is written before and completed after).

## Acceptance criteria
1. Every required scenario 1-16 of the Phase 17 brief has a test that uses real OS processes (and real runc where a container is involved) or an explicit "simulated"/"not covered" entry here.
2. Cleanup provably does not kill a live valid attempt (concurrent reconciliation and execution test), does not touch evidence files or another case's resources, and never acts on AMBIGUOUS records (tests).
3. The reconciler works with no job-processing worker alive; two reconcilers cannot run concurrently (lock); it is safe to rerun after its own crash; a DB outage defers only the DB-dependent steps.
4. Cleanup outcomes and errors are journaled locally (survives DB outage) and audited in the database when available.
5. Full regression on the exact final HEAD with 0 failures and 0 skips; local and remote Phase 17 HEAD equal; master untouched; no merge/rebase/PR; no production-readiness claim; every claim in this file backed by an exercised test.

## Threat model and trust boundaries (Phase 17)
Trusted: the worker host's root, its state/work/raw directories (0700, root), runc and the kernel's /proc. Untrusted: the content of evidence and everything a sandboxed tool prints. Threats addressed (T23-T27 in docs/THREAT_MODEL.md): orphans with no peer worker; killing a live attempt (pid reuse, namespace, boot semantics, races); forged owner records steering kill/delete; crash mid-cleanup and loss of forensic raw output; concurrent reconcilers and DB outage. Boundary kept: no cross-host control, no job-state writes, no evidence-store access.

## Implementation (what changed)
- `sandbox/owner.py`: record = host, boot id, PID-namespace id, pid, start time; `classify` (alive/dead/ambiguous); `make_dir` (atomic creation with record); `remove_tree` (record last, no symlink following).
- `sandbox/runc.py`: `reconcile_bundles` (validates cid pattern and `runc state` bundle before any kill; resumable), `reap_orphans` kept as a compatible wrapper, `unmatched_containers` (report only).
- `worker/rawstore.py`: owner record in raw run directories, `quarantine`, `purge_quarantine`; the age-gated sweep ignores dot-entries.
- `worker/reconcile.py` (new): `Reconciler` (pass lock, journal, audit replay, supervisor lock, status/health), CLI `argus_worker reconcile [--once|--loop|--status]`. `worker.py` calls the same pass before each claim (throttled 5 s). `settings.py`: `ARGUS_RECONCILE_INTERVAL_SECONDS`, `ARGUS_WORKER_QUARANTINE_DAYS`.
- Deployment: `deploy/systemd/argus-reconciler.service` (template), `ExecStartPre=-... reconcile --once` in the worker unit. No migration, no new dependency, no new grants, no new privileges.
- Bugs found by the tests while building this: (1) the new owner file inside raw run directories broke four Phase 15 file-count/quota assertions (the helper and `usage_bytes` now ignore it: an intended layout change); (2) the workspace sweep skipped workspaces owned by any live pid, including the sweeping process's own finished work (now only another live process or this process's active workspace); (3) the Phase 16 reaper unit tests assumed no `runc state` validation (rewritten against a scripted runc stand-in); (4) `write_status` failed when the state directory did not exist. (5) The FIRST full regression run (on 78ce1a6) failed two Phase 16 multi-process tests (SQLite and PG16) that asserted the dead attempt's raw output stays in the live store until the 1 h age-gated sweep: that behaviour was changed on purpose (the worker's pre-claim reconciliation now quarantines it at once, retained 14 days). The assertion was updated to require the quarantine (kept, never deleted, never attached to the retry's run); the regression was then re-run in full from the start.

## Test matrix (brief categories 1-16)
| # | Category | Test(s) |
|---|---|---|
| 1 | SIGKILL, live container, no other worker | test_node_recovery: `test_sigkill_with_a_live_container_and_no_other_worker_...`, supervisor test |
| 2 | Termination during claim / execution / result persistence / cleanup | `..killed_right_after_claim..`, hung-tool kill, `..before_the_result_commit..`, `..right_after_the_commit..`, `..while_deleting_the_container_state..`, `..middle_of_workspace_cleanup..` |
| 3 | Supervisor restart / crash during reconciliation | `reconciler_killed_mid_sweep` (after_kill, before_remove), `a_sigkilled_supervisor_never_blocks_its_replacement`, supervisor restart in the loop test |
| 4 | Reboot recovery | SIMULATED: `test_simulated_reboot_pid_reuse_and_ambiguous_records`; tests/worker/test_reconcile.py previous-boot case |
| 5 | Concurrent reconciliation with active workers | `a_running_supervisor_never_touches_live_workers_and_nine_jobs_complete_exactly_once`, forged-record test with a live worker |
| 6 | Cancellation racing with cleanup | `cancellation_of_a_job_whose_worker_died_races_with_reconciliation` |
| 7 | Retry and fencing | `supervisor_and_a_worker_that_is_killed_mid_job_the_job_is_retried_and_fenced`, A1 (job state/events untouched, attempt 2 recorded) |
| 8 | PID reuse and stale records | simulated-reboot test (other start time, no such pid, live pid), unit tests |
| 9 | Missing / corrupt / ambiguous records | same test (corrupt, no record, other host, other PID namespace), unit tests |
| 10 | DB outage and recovery | `database_outage_defers_raw_and_audit...` (PG: real role LOGIN withdrawal; SQLite: write lock held by another process), `without_the_database_...` (reconciler starts with an unusable data dir: SIMULATED unreachable database) |
| 11 | Evidence integrity, custody, case isolation | A1, post-commit, pre-commit and quarantine tests (hashes, custody and audit chains verified; another case's evidence and a live owner's output untouched) |
| 12 | Bundle / workspace / raw retention | quarantine retention and purge test, pre-commit quarantine test, post-commit test (referenced output kept) |
| 13 | Duplicate supervisor, idempotent sweeps | supervisor test (exit 75), `repeated_sweeps_and_a_torn_journal_line...`, mid-sweep test (third sweep reclaims 0) |
| 14 | SQLite and PG16 split roles | every test_node_recovery scenario runs on both; tests/worker/test_reconcile.py on SQLite, PG16 and split roles |
| 15 | Both seccomp modes | the allowlist class runs the SIGKILL, pre-commit-quarantine and mid-sweep scenarios; the remaining scenarios run in denylist mode only (they do not depend on the profile) |
| 16 | Existing regressions | full regression (see Results) |

## Real versus simulated
REAL: all processes, containers, signals, the database, the raw store, the audit chain, the journal replay, PG role LOGIN withdrawal. SIMULATED (labelled in the tests): reboot (boot ids and pids rewritten in records), other host and other PID namespace (records rewritten), "database unreachable" for the no-database reconciler start (an unusable data directory), 15 days of quarantine retention (manifest timestamp rewritten). Test-only fault injection lives in tests/isolation/mp_worker_main.py and mp_reconciler_main.py and is not importable by product code.

## Limitations (not solved, not tested)
A real reboot, power loss and filesystem corruption; other hosts (their leftovers are ambiguous and are never touched; shared state directories over a network filesystem are unsupported); a reconciler in a different PID namespace than the workers sees only ambiguous records and reclaims nothing; OOM/cgroup kills and kernel resource exhaustion; rootless runc; time skew (retention uses the node's clock); a reconciler that dies between the journal write and its replay only delays the audit entry (at-least-once replay: after a crash between the audit append and the offset update an entry can be audited twice, which is visible, never lost); the quarantine is not size-capped; an attacker with root on the worker host can forge records; a container that no bundle claims is only reported, never removed; recovery of a job whose lease has not yet expired waits for the lease (the reconciler does not shorten it).

## Results (exact)
Full regression, `ARGUS_REQUIRE_POSTGRES=1`, on HEAD 8dd2d807244b61ae30307639bada297a672d17fc (all eight groups exit status 0, 0 failures, 0 errors, 0 skips; 3734 s): unit 200 (4 s), integration 264 (182 s), security 70 (10 s), isolation 279 (2153 s), worker 260 (332 s), graph 277 (754 s), e2e 18 (22 s), api 79 (277 s) = 1447 tests. Versus the Phase 16 baseline (1366): +81 = unit +9, isolation +39, worker +33 (new tests; the Phase 16 tests all still pass, one assertion was updated deliberately, see Implementation (5)). Targeted new suites: tests/unit/test_sandbox_owner.py 19; tests/worker/test_reconcile.py 11 on SQLite plus the same class on PostgreSQL 16 and split roles; tests/isolation/test_node_recovery.py 18 (denylist) + 3 (allowlist) on SQLite; test_node_recovery_pg.py 18 on PostgreSQL 16 split roles.
The regression was run again on the final commit of this branch, which differs from 8dd2d80 only by this Results section (docs-only, verified with `git diff --stat`); the counts of that run are in the final report.
Guarantees backed by these tests: see the matrix above. Assumptions NOT tested: see Limitations.
