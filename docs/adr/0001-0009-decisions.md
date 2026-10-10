# ADR 0001 to 0009

## 0001 Deployment
Self-hosted, single-tenant, Docker Compose. Services: api, worker(s), postgres, opensearch,
object store (S3-compatible with object lock), queue, web. Scaling later by adding workers
and queues; no multi-tenancy in the data model beyond case-level isolation.

## 0002 Data stores
PostgreSQL is the only system of record. OpenSearch holds a derived index of events,
artifacts and IOCs and must be fully rebuildable from Postgres. The investigation graph is
stored as entity/relation tables with recursive queries. Benchmarks at realistic event
counts must run before this is final; if they fail, revisit (record the result in a new ADR).
Queue and object store products are chosen by license review (see LICENSE_MATRIX.md).

Addendum (Phase 1): the service depends on an `EvidenceRepository` protocol. SQLite is retained for development and
tests only; PostgreSQL is the production backend with versioned, checksum-pinned migrations and a fail-closed schema gate.
Hash chains are computed in application code for every backend; PostgreSQL additionally enforces linkage, append-only
and immutability with triggers. See docs/spec/POSTGRES.md for what is and is not verified.

## 0003 Sandbox
Every analysis job runs in its own container: rootless, no network, read-only root
filesystem, evidence mounted read-only, limited scratch space, seccomp profile, dropped
capabilities, CPU/memory/wall-time/output caps. Stronger isolation (gVisor or microVM) for the
heavy runtime class is evaluated, not assumed. The API process never opens evidence content.

## 0004 License policy
Each third-party tool is evaluated by its actual license text and distribution model.
Running a tool as a subprocess is not treated as exempting us from license obligations.
Verdicts are recorded per tool in LICENSE_MATRIX.md as ALLOWED, ALLOWED-WITH-CONDITIONS,
OPEN (needs legal review) or REJECTED, with the alternative if rejected. OPEN tools are not
bundled in any distributed build.

## 0005 No LLM
No language model is used to extract, confirm or create forensic findings. Findings are
created only by analysts. Deterministic rules explain every relation.

## 0006 Integrity
SHA-256 (plus MD5 and SHA-1 for interoperability) computed while streaming the upload and
stored before any processing. Hashes re-verified before and after jobs and periodically.
Derived evidence (extracted attachments, carved files, archive members) is its own evidence
record with lineage to its parent. Custody events and the audit log are append-only hash chains
enforced in the database. This proves no change since ingestion only; collection before
ingestion is out of scope and stated in every report.

## 0007 ARGUS Acquire
A standalone CLI run by the examiner on the examiner's machine for authorized devices and media.
It records hashes and a custody record at acquisition time and produces a package the platform
can import and verify. The web application never performs acquisition itself.

## 0008 Languages
UI and reports in Arabic and English with RTL support. Language support is not declared
complete until the UI and generated PDFs are tested with real Arabic content.

## 0009 Capability Registry
Supported/Partial/Unsupported status for every format, artifact and plugin is generated from
CI test results and is the only source for UI support pages and report limitations text.

## 0010 Authorization before authentication (Phase 2)
Service operations require a `Principal` issued by an `Authenticator`; audit identity is derived from it and no caller-supplied
actor exists. RBAC is a static deny-by-default role-to-permission map (admin and examiner with separated duties). Credential
verification is deliberately not hand-written: no maintained password-hashing library is available in the build environment,
so only the interfaces, the policy and a development-only identity source (refused in production) were built. See docs/spec/AUTH_RBAC.md.
