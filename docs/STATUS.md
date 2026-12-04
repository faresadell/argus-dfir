# Project Status (honest ledger)

Updated: 2026-10-25 (Phase 19)

## Implemented and tested
Branch `feature/evidence-ingest-integrity` (not merged to master). Specs: docs/spec/EVIDENCE_INGEST.md, docs/spec/POSTGRES.md.
- Hash chain and streaming hash primitives.
- Evidence ingest + integrity slice: streaming SHA-256/SHA-1/MD5, read-only storage, declared-hash check, size quota,
  custody and audit chains, sticky quarantine, fail-closed `open_for_analysis`, local anchor log, CLI.
- Phase 1 (database abstraction + PostgreSQL):
  - `EvidenceRepository` protocol; service depends on it; shared backend-independent SQL logic; SQLite kept for dev/tests.
  - Environment configuration (`Config.from_env`), fail-closed in production (no SQLite, TLS required for TCP Postgres URLs).
  - PostgreSQL migration `0001_initial.sql`, `scripts/pg_migrate.sh` (checksum-pinned, transactional), `deploy/postgres/grants.sql` (superseded in Phase 7 by roles/grants_api/grants_worker).
    **Verified on a real PostgreSQL 16.15 server** (21 tests via psql) plus PREPARE of every statement the repository emits.
  - `PostgresRepository` Python class: written, **NOT exercised with a real driver** (psycopg not installable here).
    Its 12 contract tests are reported as SKIPPED (or fail under ARGUS_REQUIRE_POSTGRES=1).
- Phase 2 (authorization layer only): `Principal`, deny-by-default RBAC (admin/examiner), audit actor derived from the principal, denials audited,
  revocable principals, dev-only identity source refused in production, CLI `--as` replaces `--actor`. **Authentication itself is NOT implemented**
  (no password/session/token code; no maintained library available). No network surface. See docs/spec/AUTH_RBAC.md.
- Phase 3 (branch `feature/phase3-analysis-workflow`, based on the Phase 2 head `18bb16d`; not merged; spec: docs/spec/ANALYSIS.md):
  case membership + scoped authorization; migration `0002` (append-only tables, grants; verified on real PostgreSQL 16);
  analysis framework (file identification, isolated runner, adapter contract/registry); **ExifTool 13.59 adapter, tested against the real tool**;
  `run_analysis` with pre/post hash verification; observations; findings with independent review; JSON + PDF reports; CLI for the whole flow.
  ExifTool, (Phase 9) qpdf and (Phase 10) the Sleuth Kit `fls` are integrated. Volatility 3, YARA, TShark, Sleuth Kit, Autopsy, Plaso, KAPE, FTK Imager are PLANNED, not integrated.
  Isolation is rlimits + timeout + process-group kill + no-network namespace: NOT a full sandbox (see ANALYSIS.md).
- Phase 4 (branch `feature/phase4-authentication`, based on Phase 3 head `2edffd8`; not merged; spec: docs/spec/AUTHENTICATION.md):
  Argon2id password verification (`cryptography`), opaque server-side sessions (hash stored, expiry, logout/revocation, lockout),
  admin-managed accounts with one role each, migration `0003` (append-only; verified on real PostgreSQL 16), CLI login/logout/whoami/passwd/user admin,
  secret handling via owner-only files/stdin/prompt, dev identity mode isolated and refused in production. **No network API existed at this phase (one exists since Phase 7); not production-ready**
  (no MFA/SSO/idle timeout/rate limiting at network level; PostgresRepository unexercised with a driver). See "Remaining limitations" there.
- Phase 5 (branch `feature/phase5-secure-api`, based on Phase 4 head `8e41e81`; not merged; spec: docs/spec/API.md):
  versioned HTTP API `/v1` (Starlette/uvicorn/pydantic) over the existing service: auth, accounts, cases/membership, evidence upload/verify/custody,
  analysis jobs, observations, findings/review, reports + download, tool catalog, health/readiness, OpenAPI. Bearer sessions only (no cookies, no CSRF surface),
  rate limits, trusted-proxy address handling, TLS/proxy configuration that fails closed, strict validation, uniform errors. **Not production-ready**:
  per-process rate limits/jobs, TLS only verified with a throw-away certificate, analysis not in a separate sandbox, no frontend.
- Phase 6 (branch `feature/phase6-secure-worker`, based on Phase 5 head `be7a629`; not merged; spec: docs/spec/WORKER.md):
  durable DB-backed job queue (migration `0004`, append-only, leases/heartbeats/bounded retries/cancel/crash recovery), a separate analysis worker
  (`services/worker`), per-job runc containers (non-root, no caps, read-only rootfs + evidence copy, no network, cgroup/rlimit limits, seccomp deny-list),
  fail-closed backend self-test, provenance + raw-output separation, API enqueues only (`/v1/jobs/{id}/cancel`, worker-reported tool status). Container
  boundaries were observed from inside real containers on the dev host (see WORKER.md §5 for exactly which). **Not production-ready**: root worker, no user
  namespace/AppArmor/allow-list seccomp by default (Phase 7 added opt-in user namespace and allow-list, split DB roles and real-PostgreSQL tests; see below).
- Phase 1 is NOT marked production-ready: see "Manual steps" in docs/spec/POSTGRES.md.
- Tests: run `scripts/run_tests.sh`; results are recorded in the latest commit/report, skipped tests are listed by the runner.

## Not implemented yet (do not assume)
MFA, SSO/OIDC, a user directory beyond local accounts, independent anchors (anchor log is a local file,
not an independent boundary), AppArmor/SELinux and rootless sandbox (not available on the dev host), more tool adapters, resumable upload sessions, derived-evidence creation,
web UI (the API exists; no frontend), plugin SDK/test kit, Capability Registry generator.
All 21 forensic modules: NOT STARTED.

## Written, not yet executed
- Repository skeleton, ADRs, threat model, license matrix, data model, plugin contract and
  capability registry specifications (documents only; they describe intent, not working code).

## Blockers found in the build environment
- PyPI is blocked by the session egress policy (HTTP 403 on CONNECT to pypi.org:443), so Python
  dependencies (FastAPI, SQLAlchemy, Alembic, pytest, ...) cannot be installed here.
- The Docker daemon is not running in this environment (client only), so Docker Compose
  cannot be exercised here.
- PostgreSQL 16.15 server binaries are present and used by the tests (temporary cluster as the `postgres` OS user).
- psycopg could not be installed (PyPI and apt do not provide it), so PostgresRepository is unexercised.

- Available in this environment: Python 3.13 stdlib, sqlite3, pydantic, jsonschema, PostgreSQL 16 server binaries.
  Not available: fastapi, sqlalchemy, alembic, psycopg, pytest. Docker daemon not running.
  Present and used by Phase 3 tests: Pillow 12.3.0, reportlab 5.0.1, poppler `pdftotext`, perl, `unshare --net` (works as root here).

## Module release gates (21)
All modules: NOT STARTED. None may be marked Supported or Partial until a test proves it.


## Phase 7 (production hardening; branch feature/phase7-production-hardening) - NOT production-ready
- PostgreSQL: `PostgresRepository` and the whole job queue (claim, lease, heartbeat, retry, cancel, result persistence, advisory lock, multi-process concurrency, crash recovery) verified on real PostgreSQL 16.15 through psycopg 3.3.6 (docs/spec/POSTGRES.md).
- DB privilege separation: `argus_api` / `argus_worker` group roles, explicit grants, DB-side job-transition guard (migration 0005), negative tests per role.
- Sandbox: opt-in user namespace and opt-in seccomp allow-list verified in real runc containers; AppArmor/rootless not available (docs/spec/WORKER.md §5).
- Reliability: raw-output quota, orphan/workspace sweeper, cleanup on failed recording, real DB-outage test, repeated cancellation, audit integrity (WORKER.md §10a).
- Deployment: docs/DEPLOYMENT.md (install, secrets, migrations, backup/restore tested on PG16, monitoring, recovery, exact remaining blockers), systemd templates (never started), LICENSE_MATRIX verified from license files.

## Phase 8 (evidence graph & correlation; branch feature/phase8-evidence-graph) - NOT production-ready
- Versioned normalized artifact model, persistent entities/relationships with per-link support, deterministic rules (file hash, process identity, record identity/conflicting timestamps, connection peers, process-connection), timeline; migration 0006; worker-side computation; 11 versioned read/request endpoints; report format v2 with correlations.
- Tested on SQLite and real PostgreSQL 16 (including split roles, DB-level attacks, concurrency/rollback) and over real HTTP.
- Limitation: process/network/host-event rules are validated only with a labelled test-double normalizer; no shipped tool emits that data yet (docs/spec/GRAPH.md §10).

## Phase 9 (graph integrity & real-tool validation; branch feature/phase9-graph-integrity-tool-validation) - NOT production-ready
- Freshness: every graph row and run carries `current|stale|superseded|source_unavailable` with reasons and versions; lists hide history unless `include_history=true`; `GET .../graph/status`; reports consistent; latest run chosen by commit-order `seq`.
- DB integrity: migration 0007 (deferred trigger "relationship needs support", `graph_runs.seq`); remaining boundary documented and tested (superuser/owner can disable; pre-existing rows not revalidated; SQLite repository-only).
- Atomic request de-duplication; concurrency, retry, failed-write, rule-version and stale-selection regression tests on SQLite and real PostgreSQL (incl. split roles).
- New tool: qpdf 11.9.0, executed in the real runc worker (both seccomp modes), output persisted with raw output and provenance; normalization rules and `claimed_time_match` documented and tested with real output (docs/spec/GRAPH.md §8c, §9a).
- Limits: only embedded PDF dates become graph artifacts; one tool version tested; a rule-logic change without version bump is not detected; the recorded fixtures are from one qpdf version.

## Phase 10 (first real forensic integration after ExifTool/qpdf; branch feature/phase10-real-forensic-integrations) - NOT production-ready
- Design and tool selection with environment evidence: docs/spec/PHASE10_DESIGN.md (Volatility 3, TShark and Plaso could not be installed or fed genuine input here; Sleuth Kit could).
- Implemented and tested: The Sleuth Kit 4.14.0 `fls` for raw ext2/3/4 images, executed in the real runc worker (both seccomp modes), raw output and provenance persisted; filesystem timestamps in the Evidence Graph (schema 2, type `filesystem_timestamp`, basis `epoch_utc`, rule `fs_entry_match`), timeline, freshness, report.
- Foundational defect fixed with regression tests: a global schema bump must not change ids/fingerprints or demote rows of older artifact types.
- NOT implemented: partitioned images (`mmls`), E01/AFF containers, NTFS/FAT, file content hashing, deleted-file recovery, Volatility/TShark/Plaso. The listing of a truncated image can look successful (tool limitation).

## Phase 11 (filesystem forensics completeness; branch feature/phase11-filesystem-forensics) - NOT production-ready
- Review and licence findings: docs/spec/PHASE11_REVIEW.md, docs/LICENSE_MATRIX.md.
- Implemented and tested with real tools: result-quality metadata for `fls` (`fls:quality`, `listing`) validated on real damaged ext4 images; `mmls` (tool `sleuthkit_mmls`, kind `mbr_disk`, artifact `disk_partition`, schema 4) on hand-assembled MBR images with genuine ext4 partitions; runc worker (both seccomp modes), graph, API, PostgreSQL 16 split roles.
- `completeness_verified` is always false: exit status 0 never means "complete". Corruption that leaves the counters consistent (e.g. a changed mtime) is NOT detected.
- NOT implemented: files inside partitions, GPT, E01/AFF, NTFS/FAT, 4096-byte sectors, content hashing, Volatility/TShark/Plaso.
- Full regression at commit d760780 (code identical to the final HEAD; only this line differs): 1123 tests, 0 failures, 0 skips (unit 164, integration 229, security 70, isolation 143, worker 202, graph 229, e2e 18, api 68). Baseline at 59e5df8 was 1033.

## Phase 12 (partition-aware filesystem forensics; branch feature/phase12-partition-aware-filesystems) - NOT production-ready
- Implemented: tool `sleuthkit_fls_partition` for primary 0x83 ext2/3/4 partitions of DOS/MBR images (512-byte sectors) via a bounded read-only view; strict validation with 13 documented rejection codes; migration 0008 (`analysis_job_inputs`); graph schema 5 (partition attributes), normalizer `sleuthkit-fls` v3 and `sleuthkit-fls-partition` v1; API field `partition_artifact_id`; report limitation text.
- `fls -o` is in sectors (measured); the design avoids the offset option entirely.
- NOT implemented: GPT, extended/logical partitions, NTFS/FAT, E01/AFF, 4096-byte sectors, deleted-partition recovery, repair, carving, a frontend, AI conclusions. One partition per job.
- Limits: `completeness_verified` always false; MBR in fixtures is synthetic (built by test code), filesystems and `fls` output are real; the view is a copy (up to 8 GiB), so very large partitions are untested.
- Pre-Phase-12 graph runs become stale after upgrade (history kept).
- Review ledger: docs/spec/PHASE12_REVIEW.md. Final regression numbers: see that file.

## Phase 13 (filesystem metadata and deleted-entry forensics; branch feature/phase13-filesystem-metadata-forensics) - NOT production-ready
Adds explicit entry states, a cross-check second fls run, `filesystem_entry` artifacts (schema 6), migration 0009, and report wording. Metadata discovery only: no content recovery, no deletion times, `completeness_verified` stays false. See docs/spec/PHASE13_REVIEW.md. Final regression counts are in the final report.


## Phase 14 (forensic timeline and cross-artifact correlation; branch feature/phase14-forensic-timeline) - NOT production-ready
Timeline v2 (interpretation, recorded resolution, partition/job/tool/normalizer provenance, explicit order, bounded paging, undated section incl. entries without attributed time), two exact-identity correlation rules (`fs_entry_identity`, `partition_membership`), report wording. No migration. Tracked limitation: real-runc tests for concurrent submissions and second-pass timeout are still missing (Phase 13 gap retained; this phase does not change the execution path). See docs/spec/PHASE14_REVIEW.md. Final regression counts are in the final report.


## Phase 15 (execution reliability, concurrency and timeline scalability; branch feature/phase15-reliability-scalability) - NOT production-ready
Closes the Phase 13/14 test gap: real-worker + real-runc + real-Sleuth-Kit scenarios for second-pass success/timeout, first-pass timeout, cleanup, retry, concurrent submissions (same and different evidence), crash/lease recovery, cancel/shutdown, quota failure and failed re-analysis, in both seccomp modes and on PG16 split roles (WORKER.md section 16). The timeline now filters, orders and pages in the database with strict keyset cursors; the 250000 refusal is gone; pages are not a snapshot (API.md). No migration. Measured numbers and all remaining limits (report path still in-memory, COUNT cost, freshness digest per request, single-process worker tests): docs/spec/PHASE15_REVIEW.md. Final regression counts are in the final report.


## Phase 16 (multi-process worker reliability and crash recovery; branch feature/phase16-multiprocess-reliability) - NOT production-ready
Real OS-process tests (SQLite both seccomp modes, PostgreSQL 16 split roles): shared queue claiming, cross-process dedup, SIGKILL/SIGSTOP/SIGTERM recovery, stale-worker refusal, cancel, bounded retries, database outage. They found and fixed: orphan container/bundle/workspace after a killed worker (ownership records + reaper) and a stale attempt committing under the same worker id (attempt fencing). No migration. Untested: other hosts, OOM, rootless runc, power loss. See docs/spec/PHASE16_REVIEW.md. Final regression counts are in the final report.

## Phase 17 (independent node recovery and orphan reconciliation; branch feature/phase17-independent-node-recovery) - NOT production-ready
A node-local reconciler (`argus_worker reconcile`, one-shot or supervisor) now reclaims the container, bundle, workspace and abandoned raw output of a dead worker WITHOUT any other worker running; raw output of an attempt that never committed is quarantined (14 days default) instead of deleted after 1 h. Identity checks use host + boot id + PID namespace + pid + start time; ambiguous records are never touched. Verified with real OS processes and real runc (SQLite, both seccomp modes for the core scenarios, PostgreSQL 16 split roles). No migration. Reboot recovery is verified only as a simulation; other hosts, OOM, rootless runc and power loss remain untested. See docs/spec/PHASE17_REVIEW.md. Final regression counts are in the final report.

## Phase 18 (evidence store crash consistency and reconciliation; branch feature/phase18-evidence-store-consistency) - NOT production-ready
Fixed a confirmed defect: an anchor-write failure (e.g. ENOSPC) AFTER the registering transaction committed used to delete the committed evidence bytes (row kept, bytes gone). After registration nothing deletes or moves evidence any more; a failed anchor is journaled (`anchor-pending.jsonl`, never a second source of truth: replay re-checks the database) and visible via `anchor_status()`. New read-only-by-default `python -m argus_core.storecheck` checks DB<->store<->anchors (distinct finding codes) and, only with `--repair`, quarantines confirmed orphan objects (14 days, `ARGUS_STORE_QUARANTINE_DAYS`), removes dead-owner staging/spool files and audits every action. No migration, dependency or grant change. Crash windows that cannot be closed and all limitations are in docs/spec/PHASE18_REVIEW.md. Final regression counts are in the final report.


## Phase 19 (analyzer contract v1 + capability registry; branch feature/phase19-analyzer-contract-capability-registry) - NOT production-ready
Adds a description/conformance layer over the 5 integrated adapters (no behaviour change: parser+normalizer output equals the Phase 18 baseline, asserted by test) and a generated, release-shipped Capability Registry (`capabilities/`, spec: docs/spec/CAPABILITY_REGISTRY.md). `GET /v1/capabilities` returns HTTP 200 with `capabilities: []` when the registry is missing or inconsistent. Report format v3 adds a `capabilities` section; v1/v2 reports stay readable. Every capability is capped at `tested` (declared ceiling); there is no parity test and no independent ground-truth fixture, so none can be `partial` or `supported`. Limits: see the spec. No migration, dependency or grant change.

## Phase 19.1 (capability registry hardening; branch feature/phase19-1-capability-registry-hardening, from 920ecd0) - NOT production-ready
Hardening of the Phase 19 registry after its merge-readiness audit; no parser, normalizer, id, timeline, worker, sandbox, migration, grant or dependency change (golden equivalence with the Phase 18 baseline is asserted). F1: an explicit per-capability dependency manifest (`capabilities/dependencies.json`: whole files and AST symbol closures) replaces the adapter/normalizer digests; mutation tests assert the EXACT set of stale capabilities; an execution trace test shows every function executed by the mapped tests is covered. Dependency tracking is NOT complete (stdlib, dynamic dispatch, unexecuted paths, worker, sandbox and OS binaries are outside it). F2/F3: one status/evidence contract; `partial` requires a passing parity test exactly as the original contract (docs/spec/CAPABILITY_REGISTRY.md at 18d5239, Rules 1-2) already said; the Phase 19 implementation had dropped that requirement and Phase 19.1 restores it, so the current implementation follows the documented requirement and no capability has yet met the evidence threshold for `partial` (none has a parity test): all five derive `tested`; evidence types are distinguished (builder-input ground truth, hand-computed, golden/recorded regression, integrity, tool consistency, internal consistency, hostile) and the misclassified tests were reclassified; ceilings unchanged (`tested`), none promoted. F4: evidence records the source commit, whether the tree was clean, and DETECTED tool versions (separate from the fixtures' expected versions); `--require-clean` and `check --strict` exist. The registry files are unsigned: a passing `check` proves consistency, not that the tests ran. Registry/report tests that touch a database ran on SQLite unless the phase report states `ARGUS_REQUIRE_POSTGRES=1` for that group.

## Phase 19.1 follow-up: Rule 3 tool-version probe (branch feature/phase19-1-rule3-tool-version-probe, from e24d3c8) - NOT production-ready
Original Rule 3 ("any tool or plugin version change resets affected records to `unverified` until tests re-run"), closure on `feature/phase19-1-rule3-drift-closure`: the first Rule 3 branch only FAILED a probe and left `registry.json`/the API saying `tested` (confirmed by audit: a plain `check --strict` passed and nothing in the repository enforces the probe). Now `capability_registry.py record-probe` (run on the release machine) records the drift of the six tracked executables (`capabilities/tools.json`) in `capabilities/tool_probe.json`, bound by sha256 to `evidence.json`; `generate` derives `unverified` (reason `tool_drift`) for exactly the affected capabilities and records the probe's sha in `registry.json`; `check --probe-tools` fails when the installed tools and the record disagree either way. Missing executables, failed probes, unparseable versions and missing baselines are drift (fail closed). `generate` alone cannot clear it and refuses a record made for other evidence; only rerun tests (a failing rerun no longer overwrites `evidence.json`) -> `record-probe` -> `generate` does. Satisfied at the build/release boundary ONLY if the procedure is run: it is not automatic, not runtime (API, loader, worker, sandbox never probe), evidence is unsigned, and perl/exiftool modules or plugins, unshare, libraries and the rootfs are not tracked; see docs/spec/CAPABILITY_REGISTRY.md, "Tool-version probe". No ceiling changed, no status promoted.

### Rule 3 release gate (branch `feature/phase19-1-rule3-release-gate`)
Audit: the repository has no CI, Makefile or release script; the only release procedure was prose in docs/DEPLOYMENT.md, and `generate` and `check --strict` both accepted a `tested` artifact for a tool whose installed version had changed (no probe, no record). Added `capability_registry.py release-check [--allow-unverified] [--receipt FILE]`, the single authoritative release command: `check --strict` (now ALWAYS probing the installed tools, no flag to omit) plus the policy that an `unverified` capability blocks the release unless explicitly accepted with `--allow-unverified` (then released truthfully and listed in a receipt bound to the sha256 of evidence, probe record and registry); a `failed` capability always blocks (superseded wording: the first gate commit let the flag waive `failed` too, corrected on `feature/phase19-1-rule3-final-corrections`). API, loader, worker, sandbox and `generate` still never probe. Not changed: parsers, normalizers, ceilings, statuses. Limits: nothing runs the gate automatically; evidence, probe record and receipt are unsigned; plugins, perl/exiftool modules, unshare, libraries and the rootfs are not tracked; the original Rule 3 wording ("plugin") exceeds the architecture and a contract amendment is proposed in docs/spec/CAPABILITY_REGISTRY.md.

### Rule 3 final corrections (branch `feature/phase19-1-rule3-final-corrections`)
Pre-integration audit findings, fixed in two commits: (1) policy/code/tests: `--allow-unverified` can no longer waive a `failed` capability (named, no receipt); `unsupported` is reported as declared (`unsupported_declared`), never promoted or conflated with `failed`; (2) documentation: the spec's release flow, command reference and probe wording now state that `--strict`/`release-check` always probe and that `release-check` is the release command; DEPLOYMENT lists `tool_probe.json` among the required release artifacts and states that the API/loader neither read it nor verify tool versions at runtime. No capability evidence, generated artifact, ceiling, parser or normalizer changed. Limits unchanged: no automatic gate, no runtime enforcement, unsigned evidence/probe record/receipt, six executables tracked, plugins and indirect dependencies not tracked (amendment proposed in the spec).

### Phase 20: release attestation and unified release gate (branch `feature/phase20-release-attestation`, base `ee63206`)
Adds `scripts/release_gate.py` (`keygen`, `attest`, `verify`, `check-attestation`; OpenSSL Ed25519, detached signature over a canonical manifest, domain-separated payload; no new dependency) and `scripts/ci_release.sh`. The manifest binds the Git commit, tree and a content digest of the release (everything except `release/attestation/`), the gate result and registry identity, and the sha256 of `evidence.json`, `tool_probe.json`, `registry.json` and `receipt.json`; `verify` also re-runs the live `release-check` and compares its receipt with the signed one. Tampering, wrong or untrusted or revoked keys, other commits/trees/histories, replayed attestations, missing or malformed files, shallow clones and dirty trees fail closed (tests: `tests/unit/test_release_attestation.py`, with mutation controls); Rule 3 is unchanged (`failed` is never attested, `--allow-unverified` accepts only `unverified`). Not changed: capabilities, ceilings, parsers, normalizers, loader, API (no runtime probing). Limits: a signature does not prove the tests ran or the environment was sound; the signer can sign anything and evidence edited before signing verifies; the repository trust file is not independent of the repository (pin the key out of band); plugins, perl/exiftool modules, unshare, libraries and the rootfs are not protected; nothing blocks a direct push to `master` (not protected) and the gate fails only when run; no GitHub Actions workflow was added (Actions could not be checked or tested from the build environment); the trusted key was generated in the build sandbox and should be replaced by the owner's own key. See docs/spec/CAPABILITY_REGISTRY.md, "Release attestation".

## Phase 21: reproducible evidence environment (branch `feature/phase21-reproducible-evidence-env`, base `aa7dbd2`) - NOT production-ready
Adds `env/` (spec, deterministic rootfs builder, lock, in-container verifier, output comparison, Dockerfile `FROM scratch`) and `scripts/repro_env.sh` (`build|verify|gate|repro|all`). The image is built OFFLINE from files already installed on the lock machine; nothing is pulled. Measured: two `rootfs.tar` builds are byte-identical; evidence.json, tool_probe.json, registry.json and registry.sha256 regenerated in the container from a clean clone are byte-identical to the committed ones; provenance.json differs by design; the image ID is not reproducible. Found by running the mapped tests in the container: Pillow, reportlab and charset-normalizer were undeclared dependencies (now pinned, still not tracked by the registry). Rule 3, ceilings, parsers, normalizers, loader and API unchanged. Limits: sources are the lock machine's installed packages (no upstream hash or signature verification, no network here); the container is not a security boundary and needs CAP_SYS_ADMIN; "environment rebuilt" and "gate passed" never mean "tests ran"; no attestation exists for this commit because no owner-controlled key exists yet (see docs/RELEASE_ENVIRONMENT.md for the key takeover steps); master is unprotected. See docs/RELEASE_ENVIRONMENT.md.

## Phase 22: owner key takeover tooling (branch `feature/phase22-owner-key-takeover`, base `48e8aeb`) - NOT production-ready
Adds `release_gate.py trust-update` (add a public key / revoke fingerprints in the trust file; Ed25519 only; refuses private material, duplicates, re-adding revoked keys, and leaving no trusted key) and `scripts/repro_env.sh attest --key K` (signs the current commit INSIDE the pinned container, key mounted read-only from outside the repo; output owned by the invoking user), plus relative-path handling in the runner. Tested end to end with temporary keys in a scratch clone: new key trusted, sandbox key revoked, attestation made in the container, gate in the container passes only with the new fingerprint pinned and fails with the revoked one or after any later change. NOT done, because it cannot be done by the project: the real owner key does not exist in the repository, so no commit after Phase 20 has an attestation and the gate refuses them. No CI workflow (a GitHub runner cannot rebuild the offline-assembled image; master is unprotected and protection is refused on this plan). Steps: docs/RELEASE_ENVIRONMENT.md.


## Phase 22 closeout (recorded on `feature/phase23-agent-tool-engine`, from `2b5d8fc`) - release validation still PENDING
Verifiable from the build sandbox: remote `master` = `18d5239de80f11619d5df0532ecc5ba442793c84` (unchanged); remote `feature/phase22-owner-key-takeover` = `2b5d8fc1c86ea068ec7a45f2646a554a683d2705`; `release/trust/trusted_keys.json` at that commit lists ONLY the sandbox key `argus-release-sandbox-1` (fingerprint `sha256:6c4a6c9b...61d7`), `revoked: []`; `release/attestation/` is the Phase 20 attestation. `release_gate.py verify` refuses: the tree is not what was attested (every commit after Phase 20 has no attestation). Rule 3 was not bypassed and no attestation, trust file or evidence was edited.
NOT verifiable from the sandbox (they exist only on the owner's machine): commit `8867893` (owner public key; it is not in the remote), the owner private key and its permissions, the local Docker image tag/ID/transfer checksum (expected tag `argus-evidence-env:e0a9697d6dc4e7de`, ID `3f5d1a0c54626b20465e1545d9456d8e99059675b6912826b43a1d4b6372b6b3`, transfer checksum `4e471e3537b0f653e01276bbe6c65f395022b1107159e404c7580dba33afa59a`, all as reported), the Ubuntu clone. They are taken from the owner's report, not re-verified. Owner-reported blocker: `unshare --net` / `--user --map-root-user` fail on that host (AppArmor); capability tests 58 total, 26 passed, 32 skipped (never counted as passed); the restriction is environmental and was not weakened. Release attestation can complete legitimately only on a host where the isolation prerequisites work (tests not skipped) and the owner signs there with the owner key; until then the gate stays blocked. Phase 22 development work is closed; release validation is pending.

## Phase 23: agent & tool engine (branch `feature/phase23-agent-tool-engine`) - NOT production-ready
Task/agent/tool contracts, deny-by-default policy, orchestrator (task DAG, capability routing), leased bounded runner (timeouts, cancellation, retries, recovery), unified results, hash-chained task events mirrored into the audit log, migration 0010, `/v1/engine/*` API, CLI runner, Evidence and File Analysis agents over real tools. Engine adapter tools run through the real worker queue in API deployments (authorization re-checked at the worker; cancel/timeout/retry without duplicate or orphan jobs). Spec and honest limits: docs/spec/ENGINE.md. No push, merge or attestation was made.

## Phase 24: web console, deployment, CI (branch `ccr-5959b24e-crrbva`, from `d4ab533`) - NOT production-ready
**Built:** API additions for the console (case status/rename with an append-only history in `case_events`, migration 0011; case activity from the audit chain;
admin audit browsing; a dashboard computed from recorded data). The **web console** `apps/web` (Next.js 16, TypeScript, EN/AR with RTL, dark/light, no
external assets): cases, evidence (upload with progress, SHA-256/integrity, custody chain verification, coverage), investigations (DAG workspace, task
detail, error explanations), findings with analyst review, timeline (UTC, uncertainty, filters), correlation (facts vs "not established"), reports
(sandboxed preview, JSON/HTML/PDF), tools and capability registry, system health, account management, audit log with chain verification, own account.
Browser to console only; the console proxies `/api/v1/*` with the session token in an httpOnly SameSite=Strict cookie; per-request CSP nonce.
**Docker Compose** stack (PostgreSQL + API + runner + console, internal TLS, production mode) and `backup.sh`; a GitHub Actions workflow.
**Found and fixed while running for real:** (1) `jsonschema` was imported by the engine but declared nowhere: fresh installs could not start the runner or
submit investigations (CI failed exactly there); now in `requirements/core.txt`. (2) The runner's documented DB role (`argus_worker`) cannot perform its own
password login on PostgreSQL; new `argus_runner` group (`grants_runner.sql`). (3) The console forwarded a browser-supplied `X-Forwarded-For` that the API
accepted: a client could choose the address used for rate limiting and audit; now dropped unless `ARGUS_TRUST_FORWARDED_FOR=1`. (4) Three PostgreSQL tests
still expected 10 migrations.
**Tested here (2026-12-04):** browser end-to-end `scripts/e2e_web.sh` (fresh SQLite stack + real runner + Chromium): **30/30 checks pass, no browser console
errors**; the same suite against the Docker stack (PostgreSQL over TLS, split DB roles, containerised runner): **30/30**. `tests/api/test_api_case_lifecycle.py`
9/9; `tests/integration/test_postgres_*` 108 run, all pass (3 skipped), including the new `test_postgres_runner_role.py`; security 70/70; isolation, worker,
graph, e2e suites OK (with skips listed by `run_tests.sh`). `backup.sh` ran and its dump restored into a scratch database.
**Still failing in this environment, pre-existing and toolchain-dependent (not caused by Phase 24; a clean checkout of `d4ab533` gave integration 10
failures / 15 errors in the same environment):** integration 10 failures / 14 errors (tests that assume qpdf/Sleuth Kit/exiftool workers or a specific tool inventory, e.g. `KeyError: 'e0.pdf'`, `missing_dependency !=
unavailable`), api 1 (`test_health_ready_tools_and_openapi_need_no_secrets`, also via the split-roles subclass), unit 6 (tool version probe, release
attestation/gate on this host). CI therefore gates only on the environment-independent suites and reports the full suite as informational.
**Not done / limits:** Arabic covers navigation, shell and common labels; most page body text is English. No load or long-running test. Images are not
published; dependency ranges are not hash-locked. The sandboxed analyzer worker is not containerised (by design). No release attestation was made; Rule 3
and the release gate were not touched.

## Phase 25: tool ecosystem: capa, FLOSS, Timesketch export (branch `ccr-5959b24e-crrbva`) - NOT production-ready
**Evaluated** 14 open-source projects (licence read from each LICENSE file, maintenance from git): see [TOOL_ECOSYSTEM.md](TOOL_ECOSYSTEM.md).
Refused for the commercial product: Atlas-Community (PolyForm Noncommercial), dissect / Hayabusa / Velociraptor (AGPL-3.0). Agent frameworks
(LangGraph, CrewAI, OpenAI Agents SDK, MIT) are ideas only; the ARGUS engine and policy stay authoritative.
**Built:** `capa.analyze` and `floss.strings` (engine/flare.py). Both are separate programs in their own virtualenv, run through `run_bounded` with
the evidence read through the analysis gate, and wired into the malware specialist and the planner (granted only while available).
- capa capabilities come with ATT&CK/MBC ids; only a fixed namespace table becomes findings.
- FLOSS runs static strings by default; emulated decoding only with `ARGUS_FLOSS_EMULATION=1`, and the mode is recorded.
- New correlation rules: `binary_address_in_capture` and `binary_host_in_dns`.
- Timesketch JSONL export of the report timeline (`format=timesketch`).
- `scripts/install_flare_tools.sh`: pinned versions; rules and signatures pinned by commit and verified by tree hash.
- Docker image stage `flare`.
- Console: an "Executable behaviour" tab, a Timesketch download, and tool licence and execution mode on the Tools page.
- A gating CI job that installs the real tools and fails if their tests skip.

**Fixed on the way:** `run_bounded` left its pipes open (ResourceWarning; this affected the yara adapter too).
**Tested here (2026-12-04):**
- `tests/integration/test_engine_flare.py`: 12/12 with the real tools installed (capa 10.0.0, FLOSS 3.2.0, gcc). Without them, 9 pass and 3 are
  skipped, and the skips are listed.
- Browser end-to-end: 30/30, now including the Timesketch download.
- Docker image built with the tools; an investigation through the console BFF in production mode found 8 capa capabilities, FLOSS strings and the
  executable↔capture correlation.
- Unit 6 / integration 10F+14E / api failures are unchanged from Phase 24 (same tests, pre-existing).

**Not done / limits:** capa and FLOSS are not compared with an independent oracle beyond the synthetic sample's source. No real malware corpus was
used. The tools' Python dependencies are not hash-locked. `ida-settings` has no licence field (OPEN). GitHub security advisories for the evaluated
projects were not queried. Inside the container, the tools run without a private network namespace (reported as such).
**Phase 25b: Sigma over EVTX.**
- `windows.sigma`: an ARGUS-authored Sigma evaluator over ARGUS's own EVTX parser, with 8 baseline rules plus an optional operator directory.
  Unsupported rule features are refused and counted.
- Wired into the Windows specialist and the planner. Matches become findings with record-level basis and `sigma.match` timeline events.
- The console has a Sigma card. PyYAML was added to the core requirements.
- Found while running the Docker stack: the image did not contain `deploy/sigma` or `deploy/yara`, so Sigma (and YARA rules) reported
  `missing_dependency` there. Both are now copied in.

**Tested here:**
- `test_engine_sigma.py` 10/10, now in the gating CI job.
- `test_engine_windows.py` still OK.
- SigmaHQ windows rules: 2,343/2,435 compile; about 17 s over 5,001 events.
- Docker stack investigation (EVTX + ELF + PCAP): 3 Sigma findings on the expected records, 8 capa capabilities and the
  executable↔capture correlation; 0 browser console errors.

**Not done:** Sigma rules for Linux and other products; aggregation and correlation rules; comparison with Hayabusa or Chainsaw output on
real logs.

## Phase 25c: real-data and reference validation of the event-log path (branch `ccr-5959b24e-crrbva`) - NOT production-ready
**Found:** on REAL Windows logs (EVTX-ATTACK-SAMPLES: 278 files, 37,364 records), the ARGUS EVTX parser decoded **0** records. Every record failed
with "template back-reference out of range". Embedded BinXml values (where Windows keeps EventData/UserData) were decoded as a standalone buffer,
but their template and name offsets are chunk-relative. The synthetic fixtures never used embedded BinXml, so earlier tests and the Docker run
did not show the defect. Every earlier claim of EVTX analysis applied to synthetic logs only.
**Fixed:**
- Embedded BinXml is decoded in place, inside its chunk.
- Values are no longer cut at 2,000 characters (limit raised to 32,768). Long encoded PowerShell command lines had been truncated, hiding the end
  of the value from `|endswith`.
- Binary values are no longer cut at 64 bytes.
- Zero FILETIMEs are rendered as the 1601 epoch, not the string "None".
- GUIDs are rendered braced, as Windows does.
- Events carry `record_number` (the record header number).
- The `windows.evtx` tool output bounds stored values at 8 KiB and lists the cut fields. Sigma reads full values.
**Sigma defects found by the reference comparison, fixed:**
- `windash` did not expand `/` switches: a real false negative on an Atomic Red Team procdump log. It also wrongly expanded dashes inside words.
- A wildcard appended after a trailing `\` was escaped.
**Tested here (2026-12-04):**
- python-evtx agreement: **37,364 / 37,364** records identical in system fields and EventData/UserData, up to documented rendering differences
  (hex padding, CR/LF, C0 controls).
- ARGUS baseline rules on real logs: exactly the 18 reviewed findings; **0 false positives and 0 false negatives** against the reviewed
  ground truth; expected non-findings hold.
- SigmaHQ (2,275 rules with events in scope) vs pySigma **on the real events**: every rule agrees under at least one `null` convention.
  337 rules match 1,211 real events.
- Generated-event comparison: 2,300 / 2,300 rules agree.
- `test_engine_sigma.py` 17/17, with new decoder tests that fail on the old parser.
- Commands and details: [SIGMA.md](SIGMA.md), [VALIDATION.md](VALIDATION.md).
- New gating CI job `reference-validation`: pinned datasets, hash-verified, fails on any skip.
**Limits:**
- Ground truth for the baseline rules was reviewed by hand on this dataset only.
- The RC4-Kerberos and Defender-disabled rules are not exercised: the dataset has no such events.
- Event message text (message DLLs) is not rendered.

## Phase 25d: execution isolation, capa/FLOSS hardening, benign false-positive measurement (branch `ccr-5959b24e-crrbva`) - NOT production-ready
- **Isolation** ([ISOLATION.md](ISOLATION.md)). External tools run in a per-run private directory, with a 0400 input copy whose hash is
  re-checked after the run. Where the kernel allows, they are Landlock-confined: read-only system/tool paths, writes only to the run's
  home/tmp/out, TCP denied, signals and abstract sockets scoped. Confinement fails closed.
  - Applied to capa, FLOSS, yara and tshark. TSK and Volatility are not yet covered (their records say so).
  - Proved by probe tests with controls (`tests/isolation/test_run_bounded_confinement.py`, 15/15 here).
- **capa/FLOSS.**
  - Every item carries provenance: tool, version, mode, rule and signature hashes, evidence hash.
  - Failure modes are tested through the full API path (MOCK tools): exit codes, malformed or oversized output, timeout, input modification,
    confinement probe. FLOSS emulation is opt-in (only `ARGUS_FLOSS_EMULATION=1`).
- **Real benign executables.** The old capa finding table gave false-positive findings on 9 of 24 benign binaries. It was reduced to
  namespaces with 0 benign hits. The false-negative effect is NOT measured: no malware corpus.
- **Tests fixed.** `test_tool_version_probe`: two probe-logic tests depended on exiftool/mmls being installed and are now hermetic, and the
  helper no longer leaks `ARGUS_*_PATH` into later tests. Remaining environment-dependent failures and their remediation:
  [TEST_FAILURES.md](TEST_FAILURES.md).
- **Console.**
  - capa and FLOSS cards show the tool version, the mode and the recorded isolation profile. A mechanism that was not in force is shown as absent.
  - The Sigma card lists refused rules with their reasons.
  - The report shows the Timesketch export status. The web e2e checks it against the real download (30/30).
  - The detections view has no e2e coverage yet: the e2e evidence set has no EVTX file and no executable.


## Phase 25e: confinement for every evidence-reading tool, UDP filter, production-container check, detections e2e (branch `ccr-5959b24e-crrbva`) - NOT production-ready
- **Confinement** now covers fls/icat (deleted-file recovery) and Volatility, alongside capa, FLOSS, yara and tshark. Each runs on a private 0400 copy,
  under Landlock, with a seccomp filter that denies IPv4/IPv6/packet sockets (UDP included).
  - Verified with real tools: TSK 4.12.1 (apt) and Volatility 3 2.29.0 (test-only checkout, never bundled).
- **Read roots** of `/` or a top-level directory are never granted (bug fixed: a tool at `/bin/<tool>` used to get `/`).
- **Production container** (`argus:local`, Docker 29.9.3, default seccomp, non-root uid 10001) enforces:
  - Landlock ABI 7;
  - the socket filter;
  - no network namespace (none available without privileges).
  
  Operators check their own deployment with `/opt/argus/bin/isolation_probe.py` ([ISOLATION.md](ISOLATION.md)).
- **Tests** for the PDF branch and graph no longer need qpdf. 10 tests that crashed with `KeyError: 'e0.pdf'` now assert the right behaviour
  for each environment.
- **Console.**
  - The detections tab says which executable tools did not run, and why.
  - Case activity filters engine steps on the server (bug fixed: the page looked empty after a second investigation).
  - The e2e covers the detections page with a synthetic EVTX file and executable, 33/33 passing.
- **Pinned tools from verified sources.** TSK 4.14.0, qpdf 11.9.0 and ExifTool 13.59 are built by `scripts/build_forensic_tools.sh` (sha256 or
  commit checked), in the CI job `forensic-tools` and in the production image (CI job `image`). With them, every environment-only failure in
  TEST_FAILURES.md passes except the Debian setuptools quirk. These binaries are not the lock machine's: the release gate is unchanged, and
  a release still needs the owner key.
- Details and the remaining environment-only failures: [TEST_FAILURES.md](TEST_FAILURES.md).
