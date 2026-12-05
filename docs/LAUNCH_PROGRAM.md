# ARGUS commercial launch program: capability inventory and build order

Started 2026-12-05 from master `a50d459`. This is the working ledger for the pre-launch scope: the commercial buildout specification
and its completeness addendum, merged into one inventory with no duplicates. Every status below was checked against the repository on
that date, not taken from older reports. A status changes only when a commit and a test that ran justify it, and each batch updates this
file.

Status legend:
- **V**: implemented and verified by tests that ran.
- **I**: implemented, with limited verification.
- **P**: partially implemented.
- **M**: missing.
- **B**: blocked, with the blocker named.
- **SV**: needs security validation.
- **LR**: needs commercial or legal review.

ARGUS is **not launch-ready** until every row in sections 1–12 is V, or B with an accepted external resolution path.

## 1. Evidence, integrity, isolation

| Capability | Status | Where / evidence | Gap |
|---|---|---|---|
| Secure intake, streaming SHA-256/SHA-1/MD5, declared-hash check, quota | V | `service.ingest`, `streamhash.py`, tests/unit | — |
| Immutable originals, read-only store, quarantine, fail-closed open | V | `store.py`, `storecheck.py` | — |
| Chain of custody, hash-chained audit log, external anchors | V | `hashchain.py`, `anchors.py`, `custody_events` | Off-host anchor storage is an operator duty |
| Tool confinement (private 0400 copy, Landlock, seccomp, rlimits, netns, timeout) | V | `engine/sandboxed.py`, docs/ISOLATION.md, tests/isolation | macOS and Windows have no backend |
| Worker sandbox (runc, OCI, seccomp) | I | `sandbox/` | Rootless runc needs host support (SV) |
| Machine-readable isolation profile per result | V | `isolation` record in every tool result | — |
| Disposable VM for behavioural (dynamic) analysis, snapshot/rollback, sinkholed network | M | — | Needs a hypervisor (KVM). This container has none, so it is **B** for verification here. Design and interface are in L6. |
| Static analysis never executes the sample | V | the capa/FLOSS/yara adapters are static; FLOSS emulation is opt-in | — |
| Evidence integrity re-verified after analysis | V | `input_copy_unchanged`, `evidence_sha256_before` | — |

## 2. DFIR analysis coverage

| Evidence type | Status | Where | Gap |
|---|---|---|---|
| Windows EVTX + Sigma | V (real data: 37,364 records) | `parsers/evtx.py`, `engine/sigma.py` | Message DLL text is not rendered |
| Linux auth/syslog | I | `parsers/authlog.py`, `linuxagents.py` | Real-data corpus validation |
| Registry (regf), Amcache, Prefetch, LNK | I | `parsers/regf.py`, `prefetch.py`, `lnk.py`, `winagents.py` | Real-data validation; ShimCache missing |
| Browser history | I | `parsers/browser.py` | — |
| Disk images: partitions, fls, deleted files (TSK) | V | `analysis/sleuthkit.py`, `mmls.py`, `engine/recovery.py` | NTFS `$MFT` parsing beyond TSK listing is missing |
| Memory (Volatility 3, operator-installed) | I | `engine/memanalysis.py` | Volatility licence is LR; never bundled |
| PCAP (native + tshark) | I | `parsers/pcap.py`, `netanalysis.py` | tshark (GPL) redistribution is LR |
| Executables: PE/ELF, capa, FLOSS, YARA, ATT&CK mapping | V | `parsers/executable.py`, `engine/flare.py`, `malware.py` | No malware corpus, so false negatives are unmeasured |
| Documents (PDF/qpdf, ExifTool) | V | `docagents.py`, `analysis/qpdf.py` | — |
| Email (EML/MBOX) | M | — | L5 |
| Cloud and identity logs (CloudTrail, Azure Activity, M365 UAL, Entra sign-ins, GCP audit) | M | — | L5 |
| VPN, firewall, DNS, proxy logs | M | — | L5 |

## 3. Investigation engine and agents

| Capability | Status | Where | Gap |
|---|---|---|---|
| Deterministic engine: policy, scheduler, retries, cancellation, hash-chained task events | V | `engine/runtime.py`, `policy.py`, `orchestrator.py` | — |
| Agent contract (capabilities, JSON schemas, permissions, concurrency) | V | `engine/agents.py` | — |
| Specialist agents: integrity, malware, disk, Windows, Linux, network, memory, documents, timeline, correlation, reporting | I | `builtin.py`, `winagents.py`, `linuxagents.py`, `malware.py`, `flare.py`, `memanalysis.py`, `netanalysis.py`, `timeline.py`, `correlate.py`, `report.py` | Agents for threat intel, IR, hunting, endpoint and cloud are missing |
| Investigation planning by content classification | V | `engine/investigate.py`, `classify.py` | Coverage report and missing-evidence detection are missing (L6) |
| Investigation Manager agent (plan, monitor, coverage, consolidation) | P | `investigate.py` plans; there is no manager review loop | L6 |
| AI interpretation clearly separated (`ai_assisted` agents may only produce hypotheses) | I | `AgentSpec.ai_assisted`, `results.py` | No LLM provider is integrated; off by default (decision) |
| Findings carry the evidence ref, tool, run id and basis | V | `results.py` `EvidenceRef`, observations | — |
| Fact / observation / hypothesis / finding distinction | I | `results.py` | Explanation record for every finding (L6) |

## 4. Intelligence and graph

| Capability | Status | Where | Gap |
|---|---|---|---|
| Normalized artifacts, entities, relationships with provenance | V | `graph/` | Verified vs inferred edge labels need to be explicit (L6) |
| Timeline (deterministic; undated items kept apart) | V | `graph/timeline.py`, `engine/timeline.py` | — |
| Cross-evidence correlation (executable↔capture, etc.) | V | `engine/correlate.py` | — |
| IOC enrichment / threat intel feeds | P | offline STIX/CSV/MISP import (L3, `hunting.py`) | Online lookups are not built; they need an explicit opt-in and must never send evidence out |
| ATT&CK mapping | V | capa and Sigma tags, hunt techniques, `/v1/cases/{id}/attack-coverage` | Matrix visual not built (table view) |

## 5. Incident response (pre-launch scope)

| Capability | Status | Where / evidence | Gap |
|---|---|---|---|
| Incidents on cases: status, severity, priority, assignee, append-only history | V | `incidents.py`, `service_incident.py`, migration 0013, docs/INCIDENT_RESPONSE.md | — |
| Data-driven playbooks, validated at load, SHA-256 recorded when applied | V | `deploy/playbooks/` (7 playbooks, 40 steps), tests/unit/test_incidents.py | — |
| Response tasks, two-person approval, execution and independent verification | V | tests/api/test_api_incidents.py | Action dispatch to endpoints is L4 |
| Containment and remediation recommendations (guidance per step) | V | playbook steps | — |
| Incident timeline and report (JSON/HTML with hash) from recorded data | V | `build_report`, `report_html` | Signed export bundle (L7, with the support bundle) |
| Post-incident review, lessons learned, follow-ups; close rules | V | `check_close` | — |
| Console: queue, detail, approvals, playbooks, review | V | apps/web `/incidents`, web e2e step | — |
| Legal hold, retention, secure disposal | V | docs/RETENTION.md, tests/unit/test_retention.py, tests/api/test_api_retention.py | — |

## 6. Threat hunting (pre-launch scope)

| Capability | Status | Where / evidence | Gap |
|---|---|---|---|
| Hypothesis hunts from a library: validated at load against positive and negative examples, SHA-256 recorded, definition copied at creation | V | `hunting.py`, `deploy/hunts/` (9 hunts), `service_hunt.py`, docs/THREAT_HUNTING.md, tests/unit/test_hunting.py | Library is small; it grows with L4/L5 data types |
| Behavioural hunts: a bounded query language (12 operators, no regex, no code) over graph artefacts and engine findings, events and indicators | V | `validate_query`, `run_query` | Event coverage is the engine's recorded sample per evidence item, stated on every run |
| IOC hunts: offline CSV, STIX 2.1 (simple equality patterns) and MISP import; unusable entries listed with reasons | V | `parse_iocs`, `run_iocs`, migration 0015 | Online enrichment is not built (needs an explicit opt-in design) |
| Execution status, coverage and missing data: `no_data` is never reported as "no matches"; matches carry exact/text assurance | V | `execute`, `coverage`; web e2e step | — |
| ATT&CK mapping and case-level coverage (hunts that ran plus Sigma/capa findings) | V | `attack_coverage`, `/v1/cases/{id}/attack-coverage` | A matrix visual is not built (table only) |
| Saved hunts, runs, notes, conclusion with rationale, reopen; append-only and audited | V | tests/api/test_api_hunting.py, PG append-only test | — |
| Link to incidents: escalation opens a `hunt` incident in the same case | V | `escalate_hunt` | — |
| Detection validation | P | each library hunt carries its own validation examples; Sigma reference tests exist | No labelled corpus to measure hunt false positives/negatives (section 10) |
| Licence gating (`threat_hunting` feature) and case scoping | V | tests/security/test_authorization.py, test_10 in tests/unit/test_hunting.py | — |
| Console: hunts list, library, new hunt (library/query/IOC), run results with coverage, conclusion, escalation | V | apps/web `/hunts`, web e2e step | — |

## 7. Endpoint investigation and live response (pre-launch scope)

| Capability | Status | Gap |
|---|---|---|
| Offline endpoint artifact analysis (Windows/Linux artifacts uploaded as evidence) | I | — |
| Endpoint enrollment, inventory, scoped credentials, revocation | M | L4 |
| Remote collection jobs (predefined collectors only, no shell), status, cancel, timeout, audit | M | L4 |
| Signed collector packages and updates | M | L4: Ed25519 manifest signing. The real signing key is the owner's (same rule as the release key). |
| Endpoint isolation and other high-impact actions behind policy and two-person approval | P | Approval model is V (L2); action dispatch is L4 |

## 8. Enterprise

| Capability | Status | Where | Gap |
|---|---|---|---|
| Local accounts, scrypt passwords, sessions, lockout, revocation | V | `passwords.py`, `session_auth.py` | — |
| Deny-by-default RBAC, separation of duties (admin/examiner), case membership | V | `auth.py` | More roles (viewer, lead, responder, hunter) are missing (L1) |
| MFA (TOTP) | M | — | L1b |
| SSO (OIDC) | M | — | L1b: OIDC code flow. A real IdP test is **B** (needs a customer or dev tenant). |
| Organizations / multi-tenancy | M | — | L1b: `org_id` on cases. Deployment-per-customer is the default isolation model. |
| Tamper-evident audit + export | V | hash chain, `/v1/audit/events` | Signed export bundle (L7) |
| Retention, legal hold, two-person disposal with certificate | V | `service_retention.py`, migration 0014, docs/RETENTION.md | Media sanitisation and backup expiry are operator duties (documented) |
| Backup / restore | P | `deploy/docker/backup.sh` | Restore test (L7) |
| Upgrades and migrations | V | `scripts/pg_migrate.sh` (checksum-pinned) | — |
| Support diagnostics without evidence | M | — | L7 |

## 9. Commercial

| Capability | Status | Gap |
|---|---|---|
| Signed offline licence, editions, seats, entitlements, 7-day trial, expiry → read-only | V | L1 done: docs/LICENSING.md; unit, API, PG and web e2e tests. A vendor production key is the owner's action. |
| Billing (Stripe/Paddle), modular, vendor-side | M | L7: provider interface + webhook signature verification. Live keys are **B** (the owner's account). |
| Website (product, pricing, downloads, docs, legal) | M | L7. Claims are generated from this ledger. Privacy and terms texts are **LR**. |
| Desktop apps (Windows, macOS, Linux) | M | L7. Linux builds here. Windows/macOS code signing is **B** (certificates are the owner's). |

## 10. Validation framework

| Capability | Status | Gap |
|---|---|---|
| Reference datasets with expected outcomes (EVTX/Sigma, pinned and hash-verified) | V | Extended per new parser |
| False-positive / false-negative measurement | P | Done for Sigma (0/0 on the reviewed set) and capa benign. A malware corpus is **B** (licensing and handling of live samples). |
| Reproducible runs, tool/version provenance, Capability Registry, portable evidence environment | V | — |

## 11. Release and supply chain

| Capability | Status | Gap |
|---|---|---|
| Release gate, attestation, owner-key trust | V (gate refuses without the owner key) | Signing happens once at the end (owner's own machine) |
| Hash-pinned build environment | V | — |
| SBOM, signed container images | M | L7 |

## 12. Playbooks (end-to-end, tested)

| Playbook | Status | Gap |
|---|---|---|
| Ransomware, account compromise, malware, network intrusion, endpoint investigation, containment and recovery | V as response workflows (validation, approvals, closing, report tested through the API) | Steps that collect from endpoints or cloud become executable in L4/L5; until then they are guided manual steps, and the playbook says so |
| Threat hunting | V for hunts over recorded data (library, query and IOC hunts; web e2e) | Hunting across endpoints needs L4 collection; until then a hunt covers what was ingested and investigated, and every run says so |

## Build order (dependency-aware)

1. **L1** Licensing and entitlements, plus roles. Every later module is gated by edition, so this comes first.
2. **L2** Incident response: incidents, playbooks, tasks, an approval model for actions, legal hold and retention.
3. **L3** Threat hunting: hunts over the normalized artifacts, IOC sets, ATT&CK coverage.
4. **L4** Endpoints: enrollment, collectors, signed jobs, and approved actions through the L2 approval model.
5. **L5** Cloud, SaaS and identity logs as evidence types, with identity detections. They feed L3 hunts.
6. **L6** Investigation manager (coverage and missing evidence), unified graph labels, explanation records, dynamic-analysis VM backend interface.
7. **L7** MFA/OIDC/orgs, website, desktop shell, billing provider, SBOM, backup/restore test, support bundle.

Decisions:
- **Deployment-per-customer** is the primary tenancy model: self-hosted, or a dedicated cloud instance. It is the strongest separation for
  evidence. In-instance organizations (L7) add a second boundary and do not replace it.
- **Licences** are verified offline with a vendor Ed25519 public key. The vendor private key never enters this repository. Tests use
  ephemeral keys, and production keys are configured by the owner, like the release key.
- **No LLM** decides findings. An optional AI explainer may only produce labelled hypotheses that reference recorded evidence.
