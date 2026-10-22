# Secure analysis worker (Phase 6)

Status: implemented on branch `feature/phase6-secure-worker` (base `be7a629`). **Not production-ready.** This document
separates what the test suite actually verified on the development host from what must be verified at deployment.

## 1. Architecture

```
 client ──HTTPS──> API process                      PostgreSQL (or SQLite in dev)              worker process (root, host or VM)
                   authenticates, authorizes,  ──>  analysis_jobs / analysis_job_events  <──   claim (lease) ─ re-authorize ─ verify hash
                   audits, ENQUEUES                 (durable queue, append-only)                copy to private workspace ─ run in runc
                   never executes a tool            analysis_runs / observations / custody      container ─ verify again ─ validate output
                                                    analysis_run_provenance, run_raw_outputs    ─ record result + job state in ONE transaction
                                                    worker_status_events  <───────────────────  report tool/backend availability
```

* The API (`services/api`) builds its service with `inprocess_analysis=False`; `Api()` refuses any other service, and a
  static test (`tests/api/test_api_no_execution.py`) asserts the package imports no subprocess/sandbox/runner and references
  no execution primitive. `/v1/tools` reports what workers reported (`unknown` when none did): the API never probes tools.
* The worker (`services/worker`, `python -m argus_worker run|once|check|build-rootfs`) is the only component that starts tools.
  It talks to the queue through the repository, the same layer the service uses: there is no separate worker API.
  It holds no user credentials: it re-checks the requesting user from the user store and case membership at execution time
  and acts under its own `worker:<id>` actor in the audit/custody chains.
* Queue backend: the existing database (PostgreSQL target, SQLite for development/tests). No broker was introduced.

## 2. Job lifecycle and queue guarantees

States (last row of the append-only `analysis_job_events` is the state): `queued -> running <-> heartbeat -> succeeded | failed | cancelled`,
with `cancel_requested` between a cancel request and the worker stopping, and `running/heartbeat -> queued` for retry/recovery.
`JOB_TRANSITIONS` (core `models.py`) is checked by the repository inside the transaction that appends the event; an illegal
transition raises. Job rows and events cannot be updated or deleted (PG triggers incl. TRUNCATE; SQLite triggers).

| Guarantee | Mechanism | Verified by |
|---|---|---|
| Survives restarts | state lives in the database, nothing in memory | `test_jobs_survive_a_service_restart`, `test_worker_restart_between_claim_and_result` |
| One active job per (evidence, tool) | checked in the submit transaction; duplicate submit returns the active job | contract + lifecycle tests |
| No double execution | claim is serialized (PG advisory lock `argus:jobs`, SQLite `BEGIN IMMEDIATE`); result needs the live lease; `analysis_run_provenance.job_id` is UNIQUE | threaded contract test (SQLite), `test_concurrent_workers_run_each_job_exactly_once`; **PG lock path not run with a driver** |
| Crash recovery | lease + heartbeat (`lease/3`); expired leases are requeued by the next claim with exponential back-off | `CrashRecovery` tests (controlled clock) |
| Bounded retries | `max_attempts` (default 3); only infrastructure failures retry (sandbox unavailable/start failure, unexpected worker error, shutdown, lease expiry) | `Retries` tests |
| No stale results | a worker that lost its lease cannot record a result, and its raw output is deleted | `test_stale_worker_result_is_discarded...` |
| Cancellation | queued: immediate. Running: `cancel_requested` seen at the next heartbeat, container killed, job `cancelled`, **no run recorded** | lifecycle + real-container tests |
| Back-pressure | `ARGUS_API_JOB_QUEUE_MAX` active jobs, then `503 queue_full` | contract + lifecycle tests |
| Failure is never success | `succeeded` only if a run with status `completed` was recorded; timeout/killed/output_limit/parse failure/integrity failure record a run with that status and the job is `failed`; infrastructure failures record no run | `FailureSemantics`, `Integrity` |
| Auditable | submitted/claimed/requeued/cancel_requested/cancelled/succeeded/failed are in the hash-chained audit log; heartbeats only in the events table | lifecycle tests |

Retry classification: not-authorized-at-execution, integrity failure, unsupported file type, profile mismatch and every tool
outcome are final. Clock assumption: leases compare UTC timestamps written by the API/worker hosts: keep them NTP-synchronised
and keep `lease_s` much larger than skew (default 60 s).

## 3. Execution profile and tool registry

Clients send only an evidence id and a tool **name**; the server maps it to an allowlisted adapter, profile, limits and rootfs.
Unknown or planned names are refused with `422` at submission, not queued. Supported profile:

| Profile | Tool | File types | Limits (server-side) |
|---|---|---|---|
| `sleuthkit-fls` | The Sleuth Kit 4.14.0 `fls` (binary at `/opt/fls/fls` plus its `ldd` libraries in the pinned rootfs, no shell, no other TSK tool) | `ext_fs` (raw ext2/3/4 image) | 120 s wall, 120 s CPU, 2 GiB memory, 64 MiB output, same pids/disk limits |
| `sleuthkit-mmls` | The Sleuth Kit 4.14.0 `mmls` (binary at `/opt/mmls/mmls` plus its `ldd` libraries, added with `build-rootfs --mmls`; tool name `sleuthkit_mmls`) | `mbr_disk` (raw disk with a DOS/MBR table at sector 0) | 60 s wall, 60 s CPU, 1 GiB memory, 1 MiB output, same pids/disk limits |
| `qpdf-structure` | qpdf 11.9.0 (binary at `/opt/qpdf/qpdf` plus its `ldd` libraries in the pinned rootfs, no shell) | pdf | 60 s wall, 60 s CPU, 2 GiB memory, 32 MiB output, same pids/disk limits |
| `exiftool-metadata` | ExifTool (pinned rootfs, perl + ExifTool tree only) | jpeg, png, gif, tiff, webp, pdf | 60 s wall, 60 s CPU, 2 GiB memory, 16 MiB output, 64 pids, 256 MiB `/work`+`/tmp` each |

No other tool is integrated (volatility3, yara, tshark, ... are *planned*, never reported available).

## 4. Isolation (runc backend) — what is applied

Per job, a fresh OCI bundle is generated and run with rootful `runc`:

non-root uid/gid 65534; all capability sets empty; `no_new_privs`; read-only rootfs (no shell, no coreutils, no `/etc/passwd`);
tmpfs `/work` and `/tmp` (size-capped, `nosuid,nodev,noexec`); the verified private evidence **copy** bind-mounted read-only at `/input`
(`ro,noexec`) — the only host path visible; no `/sys`, no container-engine socket, no home or data directory; empty network namespace
(no interface configured); pid/ipc/uts/mount/cgroup namespaces; cgroup memory/pids/cpu limits; rlimits CPU/FSIZE/NPROC/NOFILE/CORE=0;
fixed environment with no `ARGUS_*` variables; seccomp **deny-list** (`argus-denylist-1`: mount family, ptrace, process_vm_*, bpf,
unshare/setns, namespace-creating clone/clone3, keyrings, kernel modules, ...). The worker starts runc with a scrubbed environment.
The rootfs is built by `python -m argus_worker build-rootfs`, its tree digest is stored in `MANIFEST.json`, re-verified before **every** job,
and recorded in each run's provenance. If the self-test (a real container started with the real spec that must observe uid, empty caps,
`no_new_privs`, seccomp mode 2, loopback-only network, read-only root, clean env) fails, the backend is unusable: the worker claims nothing
and workers report the tool `unavailable`. **Fail closed.**

`unsafe-local` (the Phase 3 rlimits + `unshare --net` runner) exists for development only. It needs `ARGUS_WORKER_ALLOW_UNSAFE=1`, is refused
when `ARGUS_ENV=production`, reports `is_sandbox=false`, and runs (and the reports it feeds) are labelled "NOT a sandbox".

## 5. Tested controls vs deployment-verified controls

"Tested" = observed from inside a real runc container (or through a real worker + real container) by `tests/isolation/` on the
development host (Firecracker VM, kernel 6.18, root, runc 1.5.1, cgroup v1). They SKIP LOUDLY, never pass silently, when runc is unusable.

| Control | Status | Evidence |
|---|---|---|
| uid 65534, empty capabilities, `no_new_privs`, seccomp filter active | **Tested** | `IdentityAndPrivileges`; self-test |
| Privileged syscalls (mount, chroot, ...) fail | **Tested** | `test_privileged_syscalls_fail` |
| seccomp is what blocks ptrace / namespace clone | **Tested** with a control experiment (same call succeeds without the filter) | `SeccompControl` |
| Host files invisible; container-engine sockets unreachable; no host secrets in env | **Tested** (probe of `/etc/shadow`, a host marker file, docker/containerd sockets, env) | `FilesystemBoundary`, worker `hostile` test |
| Rootfs and `/input` read-only; original evidence cannot be modified by the tool; `/input` not executable | **Tested** | `FilesystemBoundary`, worker `hostile` test |
| Disk quota (tmpfs cap) and per-file size limit | **Tested** | `test_disk_limit_...`, `ResourceLimits` |
| Network: no interface beyond loopback, no external connect | **Tested** | `NetworkBoundary`, worker `hostile` test |
| pids limit (fork bomb contained, no leftover processes) | **Tested** | `test_fork_bomb_is_contained...` |
| Memory limit (OOM kill → failed run, no observations) | **Tested** | `test_memory_*` |
| CPU **time** limit (rlimit) | **Tested** | `test_cpu_time_limit` |
| Output size limit | **Tested** | `test_output_limit*` |
| Wall-clock timeout kills and cleans up the container | **Tested** | `test_timeout_*` |
| Cancellation kills the container promptly | **Tested** | `test_cancel_kills_running_container` |
| Tampered rootfs refused (fail closed) | **Tested** | `FailClosed`, `RootfsTamper` |
| Cleanup of containers, bundles and workspaces | **Tested** (no leftovers after runs, timeouts, cancels) | worker runc tests |
| Hash verification before/after; copy-only execution; results discarded on integrity failure | **Tested** (logic with a test-double backend, and through real containers) | `Integrity`, `RealExifTool` |
| CPU **quota** (cgroup `cpu.cfs_quota`) actually throttling | **NOT tested** (configured only) | — |
| cgroup v2 hosts | **NOT tested** (host is cgroup v1) | — |
| User namespaces | **Optional, OFF by default** (`ARGUS_WORKER_USERNS=1`): verified on this host (kernel 6.18, runc 1.5.1, cgroup v1) by the full boundary suite + worker suite in real containers (`tests/isolation/test_runc_userns.py`, `test_worker_runc_userns.py`; uid_map `0 100000 65536` observed from inside). Requires a rootfs path every host uid can traverse; if it cannot work the self-test fails and the worker refuses to start. Still **rootful runc**: the runtime and the worker run as host root | host kernel/runc bugs can still reach host root; the mapping reduces, not removes, that impact |
| AppArmor / SELinux | **NOT available on this host**: no LSM interface (`/sys/kernel/security/lsm` absent, no `apparmor_parser`). Nothing was written or claimed; the isolation report says `apparmor: not configured` | — |
| Allow-list seccomp | **Optional, OFF by default** (`ARGUS_WORKER_SECCOMP=allowlist`, profile `argus-allowlist-1`): default ERRNO, syscalls from an `strace` of the pinned ExifTool over jpg/png/pdf/binary/text/missing inputs + runc post-filter calls + a small libc baseline. Verified: real ExifTool, the boundary suite and the worker suite run under it in real containers; an unlisted syscall returns EPERM from the kernel filter. Not proven complete: an input needing an unlisted syscall fails closed (tool error) | the default stays the deny-list (anything not listed allowed); the allow-list is an additional layer, not proof of containment |
| Rootless runc / rootless containers | **NOT supported**: the host is cgroup v1 without delegation, and this backend's memory/pids/CPU limits depend on cgroups, so a rootless run would drop controls; the backend requires root and refuses otherwise | — |
| Kernel/runc escape vulnerabilities, side channels | **Out of scope; cannot be tested here** | — |
| Separate DB roles for API and worker, filesystem permissions of the rootfs/evidence store, host patching | **Deployment verification** | see §7 |

## 6. Provenance and untrusted output

Each run records tool name/version, container argv, adapter version, limits, job id, worker, attempt, backend, rootfs digest, the
isolation report actually applied (derived from the spec that ran), start/finish times, exit code, before/after evidence hashes,
and the SHA-256 of raw stdout. Raw stdout/stderr bytes are stored separately (`ARGUS_WORKER_RAW_DIR`, 0600, size-capped, hash in
`run_raw_outputs`); observations are *derived* from them and bounded (≤5000, key ≤512, value ≤16 KiB, JSON-valid, known kinds), and a
parser exception is a failed run. Nothing from tool output is executed, rendered or used as a path. Reports list jobs that never produced
a run, pending jobs, non-completed runs, and runs executed by a non-sandbox backend. Orphan raw-output files (crash between file write
and database commit) are harmless but not swept.

## 7. Deployment prerequisites (checklist — NOT verified here)

1. Worker on a dedicated host/VM, running as root (rootful runc), separate from the API host; the API runs unprivileged.
2. `runc` installed (tested: 1.5.1, libseccomp 2.5.5), cgroup memory+pids controllers, `ARGUS_WORKER_RUNC` if not on `PATH`.
3. Rootfs built with `build-rootfs`, directory root-owned and not writable by anyone else; ExifTool tree obtained from a source you trust.
4. `python -m argus_worker check` must exit 0 on the target host (it runs the container self-test). Run it after every kernel/runc update.
5. Separate database roles for API and worker (`deploy/postgres/roles.sql`, `grants_api.sql`, `grants_worker.sql`; verified on PostgreSQL 16, see POSTGRES.md). The worker needs
   read access to the evidence store and write access only to the raw-output store and its work/state directories.
6. NTP on all hosts; TLS to PostgreSQL; `ARGUS_ENV=production` (which forbids `unsafe-local`).
7. Monitor `worker_status_events` freshness; alert when no worker reports a tool available.
8. Review: licences of runc/libseccomp/ExifTool (docs/LICENSE_MATRIX.md, all OPEN), PostgreSQL path with a real `psycopg` (never run in this environment).

## 8. Configuration (`.env.example`)

`ARGUS_WORKER_BACKEND` (`runc` default | `unsafe-local`), `ARGUS_WORKER_ALLOW_UNSAFE`, `ARGUS_WORKER_ROOTFS_DIR`, `ARGUS_WORKER_RUNC`,
`ARGUS_WORKER_STATE_DIR`, `ARGUS_WORKER_WORK_DIR`, `ARGUS_WORKER_RAW_DIR`, `ARGUS_WORKER_ID`, `ARGUS_WORKER_LEASE_SECONDS` (15..3600),
`ARGUS_WORKER_POLL_SECONDS`, `ARGUS_WORKER_STATUS_SECONDS`, `ARGUS_WORKER_BACKOFF_SECONDS`, `ARGUS_WORKER_CPUS`; plus the core `ARGUS_*`
variables (database, data dir, auth). Invalid values fail at startup.

## 9. Local development

```
export PYTHONPATH=packages/core:services/api:services/worker
export ARGUS_WORKER_ROOTFS_DIR=/var/lib/argus/rootfs-exiftool          # must not exist yet
python -m argus_worker build-rootfs --exiftool /path/to/exiftool/exiftool [--qpdf /usr/bin/qpdf] [--fls /opt/tsk/bin/fls] [--mmls /opt/tsk/bin/mmls]   # --qpdf and --fls are optional; without it the worker reports qpdf unavailable
python -m argus_worker check                                            # exit 0 only if secure execution is possible
python -m argus_api &                                                   # enqueues only
python -m argus_worker run                                              # executes
# no runc? development only:  ARGUS_WORKER_BACKEND=unsafe-local ARGUS_WORKER_ALLOW_UNSAFE=1  (NOT a sandbox)
scripts/run_tests.sh                                                    # includes tests/isolation (skips loudly without runc) and tests/worker
```

## 10. Threat model and residual risks

Assumed attacker: a malicious evidence file exploiting the analysis tool (code execution inside the tool), and a tool whose output is hostile.
Mitigations are §4–§6. Residual risks, stated plainly: (1) the worker runs as **root** and the container shares the host kernel: a kernel or
runc escape is a host-root compromise (user namespace and allow-list seccomp are opt-in, no LSM; default is deny-list seccomp); (2) the worker has database and evidence-store access,
so a worker-host compromise exposes them; (3) the DB roles are separated, but both can append audit/custody rows (chain-bounded) and the table owner/superuser can disable triggers; (4) the default seccomp deny-list permits every syscall not listed (the opt-in allow-list is only validated on the ExifTool workload); (5) single-node
claim fairness is FIFO only, no priorities/quotas per case; (6) heartbeats rely on synchronized clocks; (7) cancel latency is bounded by the
heartbeat interval (≤ lease/3) plus the 50 ms poll of the container wait loop; (8) PostgreSQL paths now run through psycopg (pure-Python build from a pinned GitHub checkout; the PyPI/binary install and its hashes were NOT verified here); (9) only one profile/tool exists.

## 10a. Artifact lifecycle and reliability (Phase 7)

| Situation | Behaviour | Tested |
|---|---|---|
| Raw output written, DB transaction fails/aborts | the run directory is discarded; the attempt is an infrastructure failure (retried with backoff, then final); no run, observation or finding exists | unit (SQLite) + PG16 |
| Second raw stream fails to write (disk full) | the first stream is discarded too; same retry path | unit + PG16 |
| Raw store quota (`ARGUS_WORKER_RAW_QUOTA_MB`, default 10240, 0 = off) | a write beyond the total is refused before anything is created; infrastructure failure; no partial files | unit + PG16 |
| Hard crash between raw write and commit | orphan run directory / `.tmp` file remains; `argus_worker sweep` (also at start and every 10 min in `run`) removes it only when no row references it AND it is older than `ARGUS_WORKER_SWEEP_MIN_AGE_SECONDS` (default 3600, must exceed the longest job) | unit + PG16 |
| Referenced raw output | **never** deleted. No retention/expiry policy exists for recorded raw output (deleting it would break the recorded hashes); the sweeper ignores symlinks and foreign entries | unit + PG16 |
| Workspace removal fails | logged, the recorded result is unaffected; stale `job-*` workspaces are swept by age | unit + PG16 |
| Repeated cancellation | final job: refused, no extra event; running job: ends `cancelled`, no run, no raw output | unit + PG16 |
| Worker shutdown mid-run | job re-queued (`worker_shutdown`) | unit + PG16 |
| **PostgreSQL stopped while a job runs, then restarted** | nothing is recorded or left behind; the lease expires; another worker re-queues and finishes it; exactly one run; audit chain verifies | **real server stop/start** on PG16 |
| Lease expiry / retry exhaustion / stale worker result | see §2; final `failed`, never `succeeded`, no findings | unit + PG16 |
| Audit/custody integrity after failures, retries, cancellations | chains verify | unit + PG16 |

Not implemented / not tested: per-case or per-user storage quotas, evidence-store quotas beyond the per-upload size limit, retention/legal-hold
policy, automatic disk-full detection for the evidence store or the database, behaviour when the *raw store filesystem* is read-only
(it fails the attempt like any write error but has no dedicated test).

## 11. Deferred

AppArmor/SELinux profile (no LSM on the dev host), rootless mode, making user-namespace/allow-list the default after soak testing, cgroup-v2 verification, CPU-quota measurement,
more tools/profiles, worker-side metrics endpoint, container-image (OCI image) distribution instead of a built rootfs,
Docker Compose / systemd packaging.

## 11. Graph computation (Phase 8)
The worker loop also calls `run_graph_once`: it claims the oldest pending graph request, re-authorizes the requester, computes the
correlation outside the API process and records the result plus an audit entry atomically. Failures are recorded; `final:` errors
are not retried; at most 3 attempts. The worker DB role needs the grants in `deploy/postgres/grants_worker.sql`. See GRAPH.md.

## 12. Phase 11 notes
Adapters may implement `parse_with_input(result, input_path)`; the worker calls it with the private working copy (before the copy is removed) so that facts about the input that the tool does not report (superblock, MBR) are recorded as `fls:quality` / `mmls:quality`. Fixed: the run's `tool_path` for single-binary tools was recorded as the first command-line argument (e.g. `runc:-f`); it is now the `/opt/<tool>/<tool>` path inside the rootfs. A rootfs built without `--mmls` makes `sleuthkit_mmls` report `unavailable` (jobs refused, never faked).

## 13. Phase 12 notes
Adapters with `partition_input = True` make the worker resolve the job's `analysis_job_inputs` row: it reads the `disk_partition` artifact, re-validates it against the hash-verified private copy (`argus_core.analysis.partition.resolve`), writes the view, runs the backend with the view as input directory and passes the view to `parse_with_input`. On a rejection it runs the post-job evidence verification, audits `analysis_rejected` (reason and partition id) and fails the job without a run. The worker DB role only has SELECT on `analysis_job_inputs`; the API role has SELECT and INSERT; the table is append-only (triggers). The rootfs is unchanged (the same `/opt/fls/fls`).

## 14. Phase 13 notes (second execution)
After a clean first run, the worker runs a second sandboxed `fls` invocation with a fixed argument vector (no shell, no user input) on the same verified copy, and checks the copy sha256 again. It is skipped on cancel, lost lease or kill; sandbox start failures release the job. Raw `stdout_crosscheck` is stored beside stdout/stderr. The second run's stderr is not stored. Runtime roughly doubles. In-process (unsafe) runs have no cross-check, which is reported as `crosscheck_not_available`.


## 15. Phase 14 notes
The worker execution path is unchanged in Phase 14 (no new tool, no new command, no new raw stream). Graph computation (worker side) now runs two more rules (`fs_entry_identity`, `partition_membership`) and records the timeline rule version 2 in `rule_versions`. Tracked limitation of Phase 13/14 (no real-runc scenario for concurrent submissions and second-pass timeout) was closed in Phase 15, section 16.


## 16. Phase 15: execution reliability (verified with the real worker, real runc, real Sleuth Kit)
Tests: tests/isolation/test_worker_reliability.py (SQLite, both seccomp modes, 15 tests each) and tests/isolation/test_worker_reliability_pg.py (PostgreSQL 16 split roles, denylist mode, same 15 tests). What is real: Worker, RuncBackend, rootfs, containers, fls/mmls, repository, raw store. Test doubles, labelled: a wrapper around the real backend that counts executions / holds them at a barrier / injects a start failure; a `perl` process inside the same sandbox stands in for a HUNG execution (real `fls` finishes in milliseconds and cannot be made to hang). No isolation claim rests on a fake backend.
Semantics demonstrated (not merely designed):
- Deduplication: at most one active (queued/running) job per (evidence, tool, partition artifact) under an advisory lock; five concurrent identical submissions resolve to one job id; two workers racing for it run it once (one claims, the other gets nothing). A finished job is never reused: the same request afterwards creates a NEW job and run; the earlier run's raw outputs are untouched. No deduplication crosses evidence, case or partition (same bytes ingested in two cases are two jobs; two partitions of one disk are two jobs).
- Concurrency: three workers executing different evidence overlap (three real containers alive at once); each run keeps its own evidence ids, hashes, raw-output location and provenance (worker id, attempt); no file of one job appears in another's result.
- Second-pass timeout: the second execution is killed at its configured timeout (4 s in the test, not shortened); the first pass's result is kept and valid, the job succeeds, cross-check is `not_available`, listing quality `uncertain`, `completeness_verified` false; what the killed process printed is stored verbatim as `stdout_crosscheck` and hashed in the observation. First-pass timeout: run status `timeout`, no observations, partial stdout stored, job `failed`.
- Cleanup: after every scenario there is no runc container, no process of the test tool, no job workspace and no sandbox bundle directory.
- Retry: a finished/failed job is never reopened; resubmission creates a new job and run and does not modify the failed run. Infrastructure failures (sandbox start failure, raw-store quota) release the job with back-off and `attempt` incremented; after `max_attempts` (3) the job is `failed` and nothing more is claimed; no run row and no orphan raw file remain.
- Crash/restart: a job claimed by a dead worker is requeued only after its lease expires and finishes elsewhere with attempt 2 (the dead attempt recorded no run); `sweep()` removes only age-gated stale workspaces and never the live job's; cancel during the second pass kills the container, records no run; worker shutdown releases the job, another worker completes it.
- Evidence integrity: before/after/store hashes are equal in every scenario above.
- Failed re-analysis: a failed/timed-out run never removes or alters the earlier valid graph/timeline; recomputation uses completed runs only and notes the failed run as not used.
Environment required: root, runc, the verified rootfs, Sleuth Kit (fls, mmls), e2fsprogs; PG variant needs PostgreSQL 16 + psycopg. Tests skip loudly otherwise (then none of this is verified).
NOT shown: several worker OS PROCESSES (threads of one process were used; the queue code is the same), more than three concurrent jobs, kernel resource exhaustion, cgroup memory/OOM kills of the second pass, power loss, a rootless runc, other hosts.


## 17. Phase 16: multiple worker processes, crashes and leases (verified with real OS processes)
Run any number of `python -m argus_worker run` processes against the same database. Claiming is serialized by the queue lock (advisory lock on PostgreSQL, `BEGIN IMMEDIATE` on SQLite): each job is claimed once, a process runs one job at a time, and an identical submission while a job is active returns that job (also from separate API processes). A killed or paused worker loses its job when its lease expires (`ARGUS_WORKER_LEASE_SECONDS`, 15 s minimum); the job is requeued with back-off and bounded by `max_attempts`.
Changes in Phase 16: (1) every sandbox bundle (`state/job-*`) and job workspace (`work/job-*`) has an `owner` record (host, pid, process start time); before each claim (throttled to 5 s) a worker removes the container, bundle and workspace of an owner that is provably dead on the same host. Workers on one host must therefore share `ARGUS_WORKER_STATE_DIR` and `ARGUS_WORKER_WORK_DIR` (the default under the data dir). (2) The attempt number is a fencing token: heartbeat, release, fail, cancel and result recording are refused when the job is now at a newer attempt, even under the same worker id. A fixed `ARGUS_WORKER_ID` shared by successive processes is therefore safe; two LIVE processes with the same id still make worker status rows ambiguous, so give each process its own id.
Limits: see docs/spec/PHASE16_REVIEW.md (other hosts, OOM, rootless, power loss and more are untested). Tests: tests/isolation/test_multiprocess_reliability.py (+ _pg.py), tests/unit/test_sandbox_owner.py, tests/worker/test_worker_fencing.py.

## 18. Phase 17: independent node recovery (the reconciler)
`python -m argus_worker reconcile` reclaims what DEAD worker processes of this host left behind: runc containers (killed only after `runc state` confirms the container's bundle is exactly the directory being reclaimed and the id matches `argus-<16 hex>`), sandbox bundles `state/job-*`, job workspaces `work/job-*`, and raw output of an attempt that never committed (moved to `raw/.quarantine/<run_id>.<ts>` with `QUARANTINE.json`, kept `ARGUS_WORKER_QUARANTINE_DAYS` = 14 days by default, 1..365; never deleted earlier). It processes no jobs and never changes job state, the evidence store or database rows other than appending audit entries (`node_reclaimed`, `node_quarantined`, `node_purged`, `node_left_alone_*`; actor `reconciler:<host>`).
Modes: `--once` (default; one pass, may run beside a supervisor), `--loop` (the supervisor; one per node, a second exits with status 75; every `ARGUS_RECONCILE_INTERVAL_SECONDS`, default 10, 0.5..3600), `--status` (reads `state/reconciler-status.json`: exit 0 healthy, 1 stale/unhealthy/process gone, 2 no status). Workers run the same pass (throttled to 5 s) before each claim; passes are serialised node-wide by `state/reconcile-pass.lock`.
Identity: an owner record holds host, boot id, PID-namespace id, pid and /proc start time. DEAD = same host and process gone/zombie/other start time, or a previous boot. AMBIGUOUS (other host, other PID namespace, malformed or missing record) is reported once and never touched. A record never makes the reconciler act on anything outside its own directory (no symlink is followed).
Crash safety: directories are created already holding their record (atomic rename of a hidden `.new-*` directory) and the record is removed LAST, so a worker or reconciler killed in the middle of a cleanup is finished by the next pass. Outcomes go first to `state/reconcile-journal.jsonl` (fsync) and are replayed at-least-once into the audit chain when the database is reachable (a torn last line is skipped). Without a database containers, bundles and workspaces are still reclaimed; raw decisions (need to know whether a row references the run) and audit replay wait.
Not changed: leases, back-off, attempt fencing (a reclaimed attempt's job returns to the queue only when its lease expires). Layout change: raw run directories now contain an `owner` file (not output, excluded from quota accounting). Tests: tests/worker/test_reconcile.py, tests/unit/test_sandbox_owner.py, tests/isolation/test_node_recovery.py (+ _pg.py). Limits: docs/spec/PHASE17_REVIEW.md.
