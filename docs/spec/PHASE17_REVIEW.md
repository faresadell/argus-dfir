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
