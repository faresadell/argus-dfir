# Deployment guide (reproducible install, operation, recovery)

STATUS: a procedure assembled from what was actually run in the Phase 7 environment plus clearly marked untested templates. ARGUS is
**not production-ready**; see "Remaining blockers" at the end. Tested here = Linux x86_64 VM, kernel 6.18, Python 3.13, PostgreSQL 16.15, runc 1.5.1, cgroup v1.

## 1. Topology and isolation between services

| Service | Runs as | Reaches | Must NOT reach |
|---|---|---|---|
| PostgreSQL 16 | `postgres` | its data dir | evidence store, raw store |
| API (`python -m argus_api`) | unprivileged `argus-api`, **DB role in group `argus_api`** | DB (enqueue/cancel/read), evidence store (upload/read), anchors | runc, rootfs, raw-output store write, `password_hash` of workers' view |
| Worker (`python -m argus_worker run`) | **root** (rootful runc), **DB role in group `argus_worker`** | DB (claim/record), evidence store (read), raw store, work/state dirs | API sessions/password hashes (column grants exclude them), job submission/cancellation |

Run the worker on a **dedicated host/VM** (a runc/kernel escape is host root). The API and the database may share a host. The separation of
the two DB roles is verified on PostgreSQL 16 (`tests/integration/test_postgres_roles.py`, `tests/worker/test_worker_postgres_split_roles.py`).
The OS-level separation (different Unix users and directories) is a procedure here, not something the tests can prove for your host.

## 2. Install (reproducible)
1. OS packages: PostgreSQL 16 server/client, `runc` (tested 1.5.1), libseccomp, Perl (for ExifTool inside the rootfs), Python ≥ 3.11.
2. Python: `python3 -m venv /opt/argus/venv` and install from reviewed, **hash-pinned** lock files generated from `requirements/{core,api,auth,postgres,reporting}.txt`
   (`pip install --require-hashes -r lock.txt`). NOT done here (PyPI was blocked in the build environment): the pins were never installed from these files, and
   `psycopg` was only exercised as the pure-Python implementation from a pinned GitHub checkout. Re-run the whole suite on the exact installed set.
3. Code: deploy a specific git commit of this repository (`git rev-parse HEAD` recorded with the release); no build step exists.
4. qpdf (optional, Phase 9): install qpdf >= 11 from your distribution and pass `--qpdf` to `build-rootfs`. A rootfs built before Phase 9 has no qpdf: the worker then reports qpdf `unavailable` (jobs are refused, not faked); rebuild the rootfs (new directory, new digest) to enable it. Migration order: apply `0007_graph_relationship_support.sql` before starting Phase 9 API/worker code (adds `graph_runs.seq` and the relationship-support trigger). After deploying, existing graph runs show `stale` (`version_changed`) until recomputed.
4b. Sleuth Kit `fls` (optional, Phase 10), reproducible build used for the tests: `curl -fLO https://github.com/sleuthkit/sleuthkit/releases/download/sleuthkit-4.14.0/sleuthkit-4.14.0.tar.gz`; verify `sha256sum` = `fb6ea1801bcfc4c7d3a283d7592c6bd65add655411749513b5c429b86541e9a9`; `tar xzf`, then `./configure --prefix=/opt/tsk --disable-java --disable-shared --enable-static --without-libewf --without-afflib --without-libvhdi --without-libvmdk --without-libbfio --without-zlib && make && make install` (needs gcc/g++/make; the result links only libc, libstdc++, libm, libgcc); check `/opt/tsk/bin/fls -V` prints `The Sleuth Kit ver 4.14.0`; then `python -m argus_worker build-rootfs --exiftool ... --qpdf ... --fls /opt/tsk/bin/fls` into a NEW directory (a rootfs built earlier has no `fls`; the worker then reports `sleuthkit` unavailable and refuses jobs). Tests find the binary through `ARGUS_FLS_PATH`, `PATH` or `/home/claude/thirdparty/tsk/bin/fls`; `ARGUS_REQUIRE_FLS=1` turns a missing tool or e2fsprogs into a failure instead of a loud skip. Test images are built with the system `mke2fs`/`debugfs` (e2fsprogs 1.47.0 recorded). Upgrade: a new TSK version needs a re-run of `tests/integration/test_sleuthkit_real.py` (it compares fresh output with the recorded fixtures and reports format drift); the graph schema is now 2, so earlier graph runs show `stale` (`version_changed`) until recomputed. No migration is needed. Nothing here was validated under systemd or Docker.
4c. Sleuth Kit `mmls` (optional, Phase 11): built by the same `make install` as `fls` (4b), `/opt/tsk/bin/mmls -V` must print `The Sleuth Kit ver 4.14.0`; pass `--mmls /opt/tsk/bin/mmls` to `build-rootfs` into a NEW directory (an earlier rootfs has no `mmls`; the worker then reports `sleuthkit_mmls` unavailable and refuses jobs). Tests find it through `ARGUS_MMLS_PATH`, `PATH` or `/home/claude/thirdparty/tsk/bin/mmls`. The graph schema is now 4: after deploying, earlier graph runs show `stale` (`version_changed`) until recomputed; no migration is needed. Nothing here was validated under systemd or Docker.
4a. ExifTool: obtain 13.59 (or newer after re-testing) from the official source you trust; `python -m argus_worker build-rootfs` copies it into a root-owned rootfs and writes `MANIFEST.json` (tree digest re-verified per job).
5. `python -m argus_worker check` must exit 0 on the worker host (real container self-test). Repeat after any kernel/runc update.

## 3. Configuration and secrets
- Non-secret settings: `.env.example` documents every `ARGUS_*` variable; production requires `ARGUS_ENV=production` (refuses SQLite, `unsafe-local`, plain-HTTP bind off loopback, weak Argon2 cost, missing allowed hosts).
- Secrets (DB URLs with passwords, TLS keys) are **files** (`ARGUS_DATABASE_URL_FILE`, TLS key file mode 0600) provisioned by your secret manager; never in git, units, env files or command lines. Each service gets only its own DB role's URL.
- Optional sandbox hardening (default off): `ARGUS_WORKER_USERNS=1`, `ARGUS_WORKER_SECCOMP=allowlist` — see `docs/spec/WORKER.md` §5 for what is verified.
- Worker storage limits: `ARGUS_WORKER_RAW_QUOTA_MB`, `ARGUS_WORKER_SWEEP_MIN_AGE_SECONDS` (must exceed the longest job), see WORKER.md §10a.

- **Licence (production).** A production instance without a valid licence is **read-only**: data stays readable and verifiable, but nothing new can be
  created. After the first admin signs in, install the vendor-signed licence (console → Licence, or `POST /v1/license`). Migration 0012 and
  `GRANT SELECT, INSERT ON license_installs TO argus_api` are required. See [LICENSING.md](LICENSING.md).
- **Retention and legal hold.** Disposal stays disabled until `ARGUS_RETENTION_DAYS` is set; the period is the customer's legal decision.
  Disposal needs two administrators. Migration 0014 and the grants in `deploy/postgres/grants_api.sql` / `grants_worker.sql` are required.
  Disposal deletes files only: align backup retention and media sanitisation with it. See [RETENTION.md](RETENTION.md).

## 4. Database setup and migrations (tested on PG16)
```
CREATE ROLE argus_owner LOGIN NOSUPERUSER;  CREATE DATABASE argus OWNER argus_owner;        -- passwords from your secret manager
scripts/pg_migrate.sh                                                                          -- as argus_owner; ordered, transactional, sha256 drift detection
psql -X -v ON_ERROR_STOP=1 -f deploy/postgres/roles.sql -f deploy/postgres/grants_api.sql -f deploy/postgres/grants_worker.sql -f deploy/postgres/grants_runner.sql
CREATE ROLE argus_api_svc LOGIN IN ROLE argus_api;   CREATE ROLE argus_worker_svc LOGIN IN ROLE argus_worker;   -- one group each, never both
CREATE ROLE argus_runner_svc LOGIN IN ROLE argus_worker, argus_runner;                                                 -- engine runner (Phase 24)
```
Run migrations from one process at a time; never edit an applied migration. The owner (and any superuser) can disable triggers: keep the owner credential off the services and in break-glass custody; the hash chains + external anchors are what detect such tampering.

## 5. systemd or Docker (evaluation, no security claim)
- `deploy/systemd/argus-api.service` and `argus-worker.service` are **templates**. They passed `systemd-analyze verify` (only complaint: the venv path does not exist on the test machine) and
  `systemd-analyze security --offline`: API exposure **3.0 OK**, worker **7.9 EXPOSED**. These numbers describe which directives are set, not whether an attack is stopped.
  The units were **never started** (no ARGUS stack installed under systemd here); `ProtectSystem=strict` needs `ReadWritePaths` for your data dir, which you must add and test.
  The worker unit can hardly be sandboxed by systemd because runc needs namespaces/mounts/cgroups and root: its isolation is the per-job container, not the unit.
- Docker/Compose (Phase 24): `deploy/docker/compose.yaml` runs PostgreSQL, the API, the engine runner and the web console with TLS on every internal hop,
  in production mode; built, started from empty volumes and exercised end to end on Docker 29.9 / Compose 5.7. See [DOCKER.md](DOCKER.md). The sandboxed
  analyzer worker is deliberately NOT containerised: running it inside a container would need a privileged/nested runtime, which weakens the boundary it
  exists to provide; keep it on a VM. Being in a container or a unit is not a security control by itself.
- Engine runner database role (Phase 24): the runner logs in with a password, which needs the authentication tables. Its LOGIN role is a member of
  `argus_worker` AND the new `argus_runner` group (`deploy/postgres/grants_runner.sql`: SELECT/INSERT on `auth_user_events`, `auth_login_attempts`,
  `auth_sessions`, `auth_session_revocations`, SELECT on `auth_users`; nothing else). Before Phase 24 the runner's documented role was `argus_worker` alone,
  which fails on PostgreSQL at the runner's first login (`permission denied for table auth_login_attempts`); found when the stack first ran on PostgreSQL.
  Apply `grants_runner.sql` after `grants_worker.sql` and create the runner's login role `IN ROLE argus_worker, argus_runner`. Tested:
  `tests/integration/test_postgres_runner_role.py` and the Docker stack.

## 6. Backup and restore
- Database: `pg_dump -Fc --no-owner --no-privileges -f argus.dump argus` and `pg_restore --exit-on-error --no-owner -d <new empty db> argus.dump`, then re-apply `deploy/postgres/*.sql` grants (roles are cluster-wide and are not in the dump).
  **Tested on PG16** (`tests/integration/test_postgres_backup_restore.py`): restored data identical, hash chains verify, append-only/job-guard triggers still active, a hand-edited restore is caught by the chain check.
- Also back up (NOT covered by any test): the evidence store (`ARGUS_DATA_DIR/store`), the anchor log directory (keep a copy on a separate system: it is the tamper evidence), the raw-output store, the rootfs `MANIFEST.json`, and your TLS/secret material through your secret manager.
- After any restore run: `python -m argus_worker check`, the audit chain verification (`GET /v1/audit/verification` or the CLI equivalent), and evidence verification for the cases in scope; compare the head of the audit chain with the last anchor.
- Take backups consistent with each other (database first, then file stores quiesced, or note the timestamps); evidence files referenced by the database but missing from the restored store are reported as `missing` on verification, not silently accepted.

## 7. Monitoring (what exists)
- `GET /healthz` (liveness), `GET /readyz` (DB reachable + schema present).
- Worker freshness: `SELECT worker, max(at) FROM worker_status_events GROUP BY worker` — alert when stale or when no worker reports a tool available (the API also reports tool availability only from worker reports).
- Queue health: jobs per latest state from `analysis_job_events`; alert on growing `queued` with no live worker, on `failed` with `reason` `worker_error:*`, and on `not_authorized_at_execution`.
- Integrity: periodic audit/custody chain verification; alert on any failure. Disk usage of the raw store vs `ARGUS_WORKER_RAW_QUOTA_MB`.
- No metrics endpoint, log shipping or alerting rules exist in this repository (deferred).

## 8. Recovery runbook
| Event | Action | Verified |
|---|---|---|
| Worker crash / host reboot | restart; leases expire and jobs are re-queued with backoff, finished exactly once | tests (PG16) |
| PostgreSQL outage | restart the database; workers and API retry; unrecorded work is re-run after lease expiry; nothing half-written | real server stop/start test |
| Orphan raw outputs / workspaces after a crash | `python -m argus_worker sweep` (age-gated, also automatic) | tests |
| Evidence tamper detected | evidence is quarantined (sticky); investigate from the audit/custody chains; restore from backup into a new location and compare hashes | tests |
| Suspected DB tampering by the owner/superuser | verify chains against the off-host anchor copy | detection tested; the anchor is a local file (not independent) |
| Rootfs digest mismatch | worker refuses to run jobs; rebuild the rootfs from a trusted ExifTool | tests |

## 9. Remaining blockers to production (exact list)
1. Dependencies were never installed from hash-pinned lock files; psycopg verified only as pure-Python from a GitHub checkout; the `[binary]`/libpq path is unverified.
2. The worker is rootful runc on a shared kernel; no AppArmor/SELinux (not available on the test host); user namespace and seccomp allow-list are opt-in and validated only on the ExifTool workload on one kernel/runc; rootless is unsupported.
3. Anchors are a local file, not an independent system; both DB roles can append audit/custody rows (chain-bounded); the DB owner/superuser can disable triggers.
4. No MFA/SSO; no TLS certificate lifecycle; no external rate-limit/WAF layer; the API has not had an external security review or penetration test.
5. Systemd templates never started; Docker not evaluated beyond the reasoning above; no metrics/alerting; backup of the file stores untested; no retention/quota policy beyond the raw-output quota and upload size.
6. Single tool (ExifTool) and single node; cgroup v2 and CPU-quota enforcement unverified; heartbeats rely on synchronized clocks.
7. Licenses are recorded from license files, not legally reviewed (`docs/LICENSE_MATRIX.md`).

4d. Phase 12 (migration 0008 `analysis_job_inputs`): apply with the normal migration runner; grants in `deploy/postgres/grants_api.sql` (SELECT, INSERT) and `grants_worker.sql` (SELECT) must be re-applied. Tested upgrading a restored Phase 11 database (rows unchanged, table empty). No new binary: partition listing reuses the verified `fls` in the rootfs. Reproducible test setup: Sleuth Kit 4.14.0 built from source, e2fsprogs 1.47.0 (`mke2fs`, `debugfs`), runc 1.5.1, PostgreSQL 16.

## 10. Phase 13 notes
Apply migration `0009_raw_output_crosscheck_stream.sql` (extends the `run_raw_outputs.stream` check). No new grants: the worker role already inserts into `run_raw_outputs`. SQLite databases are upgraded in place on open. Not production-ready; see STATUS.md.


## 11. Phase 14 notes
No migration and no new grants. After deploying, the latest correlation run of each case is reported `stale` (`version_changed`: two new rules, timeline 2) until a new graph request is computed; earlier rows are kept as history. (The 250000-candidate refusal described in earlier drafts no longer exists after Phase 15.) Not production-ready; see STATUS.md.


## 12. Phase 15 notes
No migration and no new grants (measurements did not demonstrate a need for an index; see docs/spec/PHASE15_REVIEW.md). The timeline endpoint no longer refuses large cases; its per-request memory is bounded by the page size, its time still grows linearly with the number of timeline candidates (COUNT scans). The cost of the graph freshness input digest per request and of report generation on large cases is unchanged. Running the real-runc reliability tests needs root, runc, the verified rootfs, Sleuth Kit and e2fsprogs (PG variant: PostgreSQL 16). Not production-ready; see STATUS.md.


## 13. Phase 16 notes
No migration, no new grants, no new dependency. Running several worker processes on one host is now exercised with real processes (SQLite file and PostgreSQL 16 split roles): give each process its own `ARGUS_WORKER_ID` (or leave the default) and let them share the state and work directories so a worker can reclaim the container, bundle and workspace of a killed peer. A killed worker's job returns to the queue after the lease (minimum 15 s). Not covered: several hosts, OOM, rootless runc, power loss (docs/spec/PHASE16_REVIEW.md). Not production-ready; see STATUS.md.


## 14. Phase 17: node reconciler (supervisor) deployment
No migration, no new grants, no new dependency; the worker database role already suffices. Files: `deploy/systemd/argus-reconciler.service` (template) and an `ExecStartPre=-... reconcile --once` in `argus-worker.service`. A unit file is only a template: verify with `systemctl is-active argus-reconciler` AND `python -m argus_worker reconcile --status` (0 = healthy; the status is trusted only if the process that wrote it still exists on this boot and wrote it within 3 intervals + 5 s).
- Startup: the worker unit reconciles once before it claims anything (also after a reboot: everything owned by a previous boot is provably dead). The reconciler unit starts independently (it does not require the worker; a worker crash must not stop it).
- Shutdown: SIGTERM ends the loop after the current pass (exit 0). SIGKILL is safe: the supervisor lock is released by the kernel and the next start finishes any half-done pass.
- Privileges: root, like the worker (it deletes rootful runc containers and root-owned directories). Nothing was added or weakened: no extra capability, runc configuration unchanged. Compromise of the reconciler = compromise of the host, as for the worker. Run both on a dedicated host.
- Ownership validation: only directories directly under the configured state/work/raw roots whose own record names a dead owner are touched; the container is killed only after its bundle path is verified. Share `ARGUS_WORKER_STATE_DIR`, `ARGUS_WORKER_WORK_DIR`, `ARGUS_WORKER_RAW_DIR` and the runc root (under the state dir) between worker(s) and reconciler; a reconciler in a different PID namespace or container sees records as ambiguous and does nothing (safe, but useless).
- Duplicates: a second `reconcile --loop` exits 75 (the unit does not restart on it).
- Database outage: local reclamation continues; raw-output decisions and audit replay resume on recovery (the journal `state/reconcile-journal.jsonl` is the durable record meanwhile; do not delete it while `reconcile-journal.synced` is behind).
- Ambiguity: items left alone are listed in the journal (`left_alone_*`); an operator decides. `argus_worker reconcile --once` prints a summary; `unmatched_containers` lists containers no bundle claims (reported only, never killed).
- Quarantine: `raw/.quarantine` is part of the retained evidence-adjacent data: include it in backups; it is purged only after the retention.
Real reboot recovery was NOT performed (simulated by rewriting boot ids); see docs/spec/PHASE17_REVIEW.md. Not production-ready; see STATUS.md.

## 15. Phase 18: evidence store reconciler
`python -m argus_core.storecheck` (read-only; exit 0 consistent, 1 findings, 2 cannot determine/bad usage). Run as the user that owns the store (the API/store user) with the same environment as the API; pass `--upload-dir` (= `ARGUS_API_UPLOAD_TMP_DIR`) so upload spool files are checked. `--repair` is explicit: quarantines confirmed orphan objects, removes dead-owner staging/spool leftovers, purges expired quarantine (after a reference re-check); `--retry-anchors` replays journaled anchors; `--case ID` restricts scope. After any restore, run with `--verify-hashes`: a consistent result needs DB, objects and anchors from the same point in time. `ARGUS_STORE_QUARANTINE_DAYS` (1..365, default 14).

## 16. Phase 19: Capability Registry
The release ships `capabilities/`; the required release artifacts are `registry.json`, `registry.sha256`, `evidence.json` and `tool_probe.json` (plus `provenance.json`, which the strict gate reads, and the human-reviewed inputs `evidence_map.json`, `fixtures.json`, `dependencies.json`, `tools.json`). The API/loader reads only `registry.json`, `registry.sha256` and `evidence.json`; it does NOT read `tool_probe.json` and does NOT verify the current tool versions at runtime: the authoritative gate runs before release, and a tool changed afterwards is not seen by the running service. The API reads it per request from `ARGUS_CAPABILITY_DIR` (default: `<repository>/capabilities`); the worker and sandbox do not read it. The authoritative release gate is `python3 -I scripts/capability_registry.py release-check [--allow-unverified] [--receipt FILE]`, run on the release machine (the repository has no CI, Makefile or release script, so this documented command is the single entry point; nothing runs it for you). It is `check --strict` (provenance warnings fail; the installed tools are ALWAYS probed, there is no flag to omit) plus the release policy, and it fails (exit 1) on: an inconsistent, stale or hand-edited `registry.json`/`registry.sha256`/`evidence.json`/`tool_probe.json`; a missing or stale probe record; tool drift that was not recorded, or recorded drift that is no longer observed; a missing executable, failed probe or unparseable version; and any capability that is `failed` or `unverified`. **Policy:** `tested` is eligible when every check passes; `unverified` is rejected unless the operator passes `--allow-unverified`, which releases it truthfully (the registry, the API and the receipt keep saying `unverified`; it is never presented as `tested`); `failed` is NEVER permitted, not even with `--allow-unverified`; `unsupported` is a declared state reported as such, never promoted. On success it prints a receipt (also written by `--receipt`) with the sha256 of `evidence.json`, `tool_probe.json` and `registry.json`, the observed tool versions and every status; the receipt is unsigned and proves nothing about who ran the check. `check --strict` is the same checks and probe without the status policy; a plain `check` (development) does not probe. Coverage is limited to the six tracked executables (exiftool, qpdf, fls, mmls, mke2fs, debugfs); plugin versions, perl and exiftool modules, `unshare`, shared libraries and the sandbox rootfs are NOT tracked and their change is not detected; evidence and the receipt are unsigned. On the release machine run `record-probe` then `generate` BEFORE the gate when tools changed: `record-probe` records drift in `tool_probe.json` (lowering exactly the affected capabilities to `unverified` at `generate`); drift alone is cleared only by rerunning the tests, then `record-probe`, then `generate`. The API, worker and sandbox never probe tools. (No `.git` needed; `--strict` also fails on a dirty/unknown source state or an undetected tool.) It reads `capabilities/dependencies.json` (the per-capability source-dependency manifest) and compares digests of the current tree. Regenerate evidence only from a clean commit: `python3 -I scripts/run_capability_tests.py --require-clean`, then `capability_registry.py record-probe` and `generate`, and commit `capabilities/` separately. If the files are missing or inconsistent the service keeps running: `GET /v1/capabilities` returns 200 with `capabilities: []`, and reports say the registry is unavailable. Statuses are evidence-derived, capped at `tested` (no capability has parity evidence, so none can be higher), and are not a certification; the files are unsigned, so a passing check does not prove the tests ran. See docs/spec/CAPABILITY_REGISTRY.md.

**Release attestation (Phase 20).** After `release-check` passes and everything is committed, sign the release: `python3 -I scripts/release_gate.py attest --key /path/outside/the/repository/private.key`, commit `release/attestation/` (`manifest.json`, `manifest.json.sig`, `receipt.json`), then run `scripts/ci_release.sh` (or `python3 -I scripts/release_gate.py verify`) on that commit and publish only on exit 0. `verify` re-runs the live `release-check` and refuses a missing, altered, replayed, wrongly signed, untrusted or revoked attestation, a different commit/tree/content, a changed evidence/probe/registry/receipt, a shallow clone and a dirty tree. Keys: generate with `release_gate.py keygen --private P --public Q` (outside the repository, 0600, never committed or logged); trust is `release/trust/trusted_keys.json`, and for real trust pin the signer out of band (`--trusted-fingerprint`, `--public-key`) because that file travels with the repository; rotate or revoke as described in the spec. Requires `git` (full history) and `openssl` 3.x. A valid signature does not prove the tests ran or that the environment was sound, plugins and untracked dependencies are not protected, the API/loader do not read the attestation, and no CI workflow is included (GitHub Actions could not be checked or tested from the build environment): `scripts/ci_release.sh` fails when run but cannot stop a direct push to `master`, which is not branch-protected. The key trusted in the repository today was generated in the build sandbox; replace it with your own before relying on attestations.

**Reproducible evidence environment (Phase 21).** `scripts/repro_env.sh build|verify|gate|repro|all` rebuilds the tool environment offline from `env/rootfs.lock.json`, verifies it inside a container, runs the release gate there, and regenerates the evidence to compare it with the committed files. It establishes that the environment equals the lock and that the registry outputs reproduce byte for byte (provenance.json excepted); it does not prove the tests are meaningful, does not make the lock's sources upstream-verified, and cannot stop a push to master. Owner key takeover and the full limits: `docs/RELEASE_ENVIRONMENT.md`.

**Owner key takeover (Phase 22).** `release_gate.py trust-update` and `scripts/repro_env.sh attest` let the owner replace the sandbox key and sign a release without installing the tools; the key must be generated and kept by the owner (never in the repository, a chat or a log) and its fingerprint recorded outside the repository. Steps and limits: `docs/RELEASE_ENVIRONMENT.md`.

