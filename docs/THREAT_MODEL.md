# Threat Model (v1 draft)

## Assets
Evidence originals and derived evidence; custody and audit chains; analysis results and findings;
signed reports; user credentials and keys.

## Trust boundaries
Browser to API; API to database and object store; worker to sandbox; sandbox to evidence mount.
Evidence content is treated as hostile at all times.

## Threats and controls
| ID | Threat | Control | Verified by |
|---|---|---|---|
| T1 | Malicious evidence exploits a parser | Per-job sandbox, no network, read-only inputs, resource caps | security tests (not yet written) |
| T2 | Sandbox escape | Rootless, seccomp, dropped caps, optional stronger isolation | escape test suite (not yet written) |
| T3 | Zip bomb, huge output, deep nesting | Size, ratio, depth and output limits | hostile tests |
| T4 | Path traversal and symlinks in archives | Safe extraction inside sandbox only | hostile tests |
| T5 | Evidence tampering after upload | Hash at ingest, re-verify, read-only storage, custody chain | integrity tests |
| T6 | Audit or custody tampering | Hash chain, INSERT-only DB privileges, verification routine | tamper tests |
| T7 | Cross-case data access | Case membership checks on every query, RBAC. RBAC exists (Phase 2); case membership does NOT yet | authorization tests (membership not yet written) |
| T8 | Credential theft or brute force | Argon2id hashing, lockout/rate limits, short-lived tokens | auth tests |
| T9 | Fabricated results injected into the DB | Ingest requires real job id, tool, raw output hash; schema validation | plugin test kit |
| T10 | Data exfiltration by analyzer | No network in sandbox; external lookups disabled by default | network tests |
| T11 | Supply chain (tools, images, dependencies) | Pinned versions and hashes, SBOM, license and vuln scan | CI |
| T12 | Unsupported claims in reports | Report text generated from Capability Registry and findings only | report tests |
| T13 | SQL injection or malformed input reaching the database | Parameterized statements only; constants for identifiers; DB CHECK constraints on formats | statement PREPARE test, constraint tests |
| T14 | Privileged or compromised app credentials rewrite history | App role has no UPDATE/DELETE/TRUNCATE on history, is not the table owner; append-only and sticky-quarantine triggers | LeastPrivilegeTests (real PG) |
| T15 | Table owner / superuser disables triggers and rewrites rows | NOT prevented by the database (asserted by test). Detection via hash chain + external anchors; independent anchor backend is Phase 3 | known-limitation test |
| T16 | Schema drift (migration edited or skipped) | sha256-pinned migrations; app refuses to start on any mismatch | MigrationRunnerTests, SchemaGate |
| T17 | Weak production configuration (SQLite, no TLS, secrets in repo) | Config fails closed in production; *_FILE secrets; no credentials in source (tested) | config tests |
| T18 | Unauthenticated / caller-chosen actor identity | PARTIAL. Audit actor is now derived from an authenticated `Principal`; operations require a current principal and a role permission (deny-by-default, denials audited). Real authentication is NOT implemented; only a dev authenticator (refused in production) can issue principals. Principal seal does not stop in-process code | tests/security/test_authorization.py, tests/unit/test_auth.py |
| T19 | Privilege misuse between roles (admin touching evidence, examiner attesting audit) | Separation of duties in role policy; every operation x role tested | allow/deny matrix |

## Out of scope / residual risk
Collection before ingestion (hence ARGUS Acquire); legal admissibility, which depends on
jurisdiction and procedure; compromise of the host OS or container runtime.


## Phase 16 addendum (worker crash and lease threats; see docs/spec/PHASE16_REVIEW.md)
| ID | Threat | Mitigation | Verified by |
|---|---|---|---|
| T20 | Killed worker leaves a running container with no timeout enforcement, its bundle and a private evidence copy | ownership records + reaper on the same host before each claim | tests/isolation/test_multiprocess_reliability.py (SIGKILL with live container), tests/unit/test_sandbox_owner.py |
| T21 | A stale or paused worker (same or other worker id) records a result or extends a lease for an attempt it lost | lease check + attempt fencing on heartbeat/release/fail/cancel/result | test_worker_fencing.py, real-process stale-worker tests |
| T22 | Reaper used to delete foreign directories (other hosts, symlinks, forged container ids) | provably-dead-owner rule, same host only, strict container-id pattern, symlinks ignored | tests/unit/test_sandbox_owner.py |
Residual: an attacker able to write into the worker's state directory could forge ownership records; that directory is root-only (0700) and inside the trusted worker host. Dead workers on OTHER hosts and OOM/power-loss are not covered.


## Phase 17 addendum (node recovery; see docs/spec/PHASE17_REVIEW.md)
| ID | Threat | Mitigation | Verified by |
|---|---|---|---|
| T23 | No other worker exists, so a killed worker's container/bundle/workspace stay forever | stand-alone reconciler (one-shot before worker start, or supervisor) | tests/isolation/test_node_recovery.py |
| T24 | Reconciler kills a LIVE attempt (pid reuse, other PID namespace, other boot semantics, race with a worker) | record = host+boot+pidns+pid+start; only provably dead is acted on; ambiguity is never touched; shared node-wide pass lock | test_node_recovery.py, tests/unit/test_sandbox_owner.py, tests/worker/test_reconcile.py |
| T25 | Forged owner record steers `runc kill`/delete at another container or directory | container id pattern + `runc state` bundle must equal the directory; symlinks never followed; only direct children of the configured roots | test_node_recovery.py (forged record), tests/unit/test_sandbox_owner.py |
| T26 | Crash mid-cleanup leaves a directory nothing can reclaim, or deletes forensic raw output | record created atomically with the directory and removed last; unreferenced raw output is quarantined with retention, referenced output is never touched | test_node_recovery.py, tests/worker/test_reconcile.py |
| T27 | Two reconcilers race; database outage loses reclamation records | supervisor lock + pass lock; local fsync journal replayed into the audit chain | test_node_recovery.py (duplicate, outage), test_reconcile.py |
Residual: whoever can write the state/work/raw directories as root can forge records (they are root-only, on the trusted worker host). Another host's leftovers and a real reboot are not covered.

## Phase 18 addendum: evidence store crash consistency
| # | Threat | Control | Tests |
|---|---|---|---|
| T28 | Committed evidence bytes deleted after a post-commit failure (anchor ENOSPC) | hard boundary: after registration no handler deletes/moves; anchor failure is journaled and surfaced | tests/worker/test_store_consistency.py (IngestBoundary), tests/isolation/test_store_crash*.py |
| T29 | Reconciler deletes referenced evidence or a live upload | DB reference check first (fail closed), ownership records (dead only), quarantine instead of delete, purge re-checks references | test_store_consistency.py (Repair), test_store_crash*.py |
| T30 | Restored DB/objects/anchors out of step silently accepted | distinct finding codes; `consistent` only without findings above info; no automatic anchoring | test_store_consistency.py (RestoreAsOneLogicalSet, AnchorIntegrity) |
Residual: crash between registration and the journal write is detected (tail lag) but not auto-recoverable; legacy pre-Phase-18 orphans (no intent) are reported only; fsync of the cross-directory rename is not separately verified; single-host store only.
