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
- **D**: deferred by an explicit owner decision (recorded in the row); not a launch blocker.

ARGUS is **not launch-ready** until every row in sections 1–12 is V, D, or B with an accepted external resolution path.

## 1. Evidence, integrity, isolation

| Capability | Status | Where / evidence | Gap |
|---|---|---|---|
| Secure intake, streaming SHA-256/SHA-1/MD5, declared-hash check, quota | V | `service.ingest`, `streamhash.py`, tests/unit | — |
| Immutable originals, read-only store, quarantine, fail-closed open | V | `store.py`, `storecheck.py` | — |
| Chain of custody, hash-chained audit log, external anchors | V | `hashchain.py`, `anchors.py`, `custody_events` | Off-host anchor storage is an operator duty |
| Tool confinement (private 0400 copy, Landlock, seccomp, rlimits, netns, timeout) | V | `engine/sandboxed.py`, docs/ISOLATION.md, tests/isolation | macOS and Windows have no backend |
| Worker sandbox (runc, OCI, seccomp) | I | `sandbox/` | Rootless runc needs host support (SV) |
| Machine-readable isolation profile per result | V | `isolation` record in every tool result | — |
| Disposable VM for behavioural (dynamic) analysis, snapshot/rollback, sinkholed network | M | — | Needs a hypervisor (KVM). This container has none, so it is **B** for verification here. Not built in L6: the requirements (isolation design, isolation verification, legal review of the sandbox product) are stated in `docs/INVESTIGATION_MANAGER.md`. ARGUS never executes evidence. |
| Static analysis never executes the sample | V | the capa/FLOSS/yara adapters are static; FLOSS emulation is opt-in | — |
| Evidence integrity re-verified after analysis | V | `input_copy_unchanged`, `evidence_sha256_before` | — |

## 2. DFIR analysis coverage

| Evidence type | Status | Where | Gap |
|---|---|---|---|
| Windows EVTX + Sigma | V (real data: 37,364 records) | `parsers/evtx.py`, `engine/sigma.py` | Message DLL text is not rendered |
| Linux auth/syslog | I | `parsers/authlog.py`, `linuxagents.py` | Real-data corpus validation |
| Registry (regf), Amcache, ShimCache (AppCompatCache), Prefetch, LNK | I | `parsers/regf.py`, `shimcache.py`, `prefetch.py`, `lnk.py`, `winagents.py` | Real-data validation; ShimCache XP/Vista layouts not supported |
| Browser history | I | `parsers/browser.py` | — |
| Disk images: partitions, fls, deleted files (TSK) | V | `analysis/sleuthkit.py`, `mmls.py`, `engine/recovery.py` | Extracted `$MFT` files are parsed (row below); `$MFT` inside a disk image is still listed through TSK only |
| NTFS `$MFT` (extracted file): deleted records, `$SI`/`$FN` timestomping, ADS, Zone.Identifier | I | `parsers/mft.py`, `winagents.py` (`windows.mft`) | Synthetic fixtures only (MFTECmd oracle comparison pending); attribute lists, `$UsnJrnl`, `$LogFile`, `$I30` slack not read |
| NTFS change journal `$UsnJrnl:$J` (extracted, non-sparse): creations, deletions, renames, mass-rename and mass-deletion bursts | I | `parsers/usnjrnl.py`, `winagents.py` (`windows.usnjrnl`) | Synthetic fixtures only; names and directory record numbers, not full paths (no join with `$MFT` yet); a `$J` that keeps its sparse head is not recognised by signature |
| Recycle Bin `$I` records: original path, size, deletion time; deleted executables | I | `parsers/recyclebin.py`, `winagents.py` (`windows.recyclebin`) | Synthetic fixtures only; one `$I` per evidence item; the account (folder SID) is not in the file; a version 2 path longer than about 1,000 characters is not recognised by the classifier |
| Scheduled tasks (Task Scheduler XML): persistence from user-writable paths, script hosts with encoded/download arguments, hidden tasks | I | `parsers/schtask.py`, `winagents.py` (`windows.schtask`) | Synthetic fixtures only; one task file per evidence item; configuration, not execution history (that is in the TaskScheduler event log); environment variables are not expanded |
| Compound files (OLE2) and Jump Lists: recent and pinned items, host name, admin-share access | I | `parsers/cfb.py`, `parsers/jumplist.py`, `winagents.py` (`windows.compound`) | CFB reader checked against LibreOffice-written files; DestList fixtures are synthetic, laid out from one public format description (not checked against files from Windows); the application (AppID) is in the file name, not the content; legacy Office content not yet analysed |
| Custom destinations Jump Lists (`*.customDestinations-ms`): custom categories and user tasks, link targets and arguments, admin-share and script-host links | I | `parsers/customdest.py`, `parsers/lnk.py` (`length`), `winagents.py` (`windows.customdest`) | Synthetic fixtures only, laid out from one public format description (libyal dtformats), not checked against files written by Windows; entries of a class other than Shell Link cannot be sized and stop reading; no timeline (no own time) |
| PowerShell PSReadLine history: credential theft, evidence removal, defence weakening, download cradles, remoting, persistence, account changes, discovery | I | `parsers/pshistory.py`, `winagents.py` (`windows.pshistory`) | Synthetic text only; pattern classes are string patterns (obfuscated commands are not decoded); no time, user or host in the file; commands PSReadLine chose not to save are absent |
| ShellBags (UsrClass.dat / NTUSER.DAT BagMRU): folders shown in Explorer, including network shares and removable drives, with folder times and MFT references | I | `parsers/shellbags.py`, `parsers/regf.py`, `winagents.py` (`windows.registry`) | Synthetic shell items only, laid out from libyal libfwsi, not checked against hives from Windows; uncommon shell item classes (URI, MTP, delegate folders, compressed folders) are listed by class byte, not decoded |
| SRUM (`SRUDB.dat`, read through a new ESE database reader): network bytes and resource use per application and user, transfer tools, programs in temporary/download folders, large uploads; other ESE databases are listed by table, not interpreted | I | `parsers/ese.py`, `parsers/srum.py`, `winagents.py` (`windows.ese`) | Checked against one real SRUDB.dat (plaso test data, Windows 10, 2017-2018; row counts and one application's totals) plus synthetic databases; transaction logs not applied; checksums not verified; multi-valued columns read to their first value; SRUM does not record destinations or files |
| WebCache (`WebCacheV01.dat`: IE 10/11, legacy Edge, WinINet apps): browsing history, downloads (source, referrer, saved path), cookie domains; downloads of executables, downloads from and visits to bare public IPs, file-sharing/paste services | I | `parsers/webcache.py`, `parsers/esekind.py`, `winagents.py` (`windows.ese`) | Checked against one real WebCacheV01.dat (plaso test data, Windows 8.1, 32 KiB pages) plus synthetic databases; download record roles inferred from string shape (layout not publicly documented); URL query strings removed; history keeps the last visit per URL; Chromium-based Edge and other browsers are not read |
| Registry user and program activity: UserAssist, RunMRU, TypedPaths (NTUSER.DAT); BAM/DAM last executions and services (SYSTEM); dual-use tools, programs in user-writable folders, Run-dialog commands, services that start script hosts or live in user-writable folders | I | `parsers/useract.py`, `parsers/regf.py`, `winagents.py` (`windows.registry`) | Synthetic hives only, laid out from libyal winreg-kb, not checked against hives from Windows; tool names matched by file name (renamed tools missed); RunMRU/TypedPaths carry only the key's last-write time |
| Office VBA macros, legacy (.doc/.xls/.ppt) and OOXML (`vbaProject.bin` in .docm/.xlsm/.pptm): source extracted, auto-run entry points, shell/download/PowerShell/obfuscation markers | I | `parsers/ovba.py`, `winagents.py` (`windows.compound`), `parsers/docmeta.py` | Synthetic projects only; decompression checked against published vectors, not against Office-written files; p-code (VBA stomping) not read; document text and embedded objects not analysed |
| Memory (Volatility 3, operator-installed) | I | `engine/memanalysis.py` | Volatility licence is LR; never bundled |
| PCAP (native + tshark) | I | `parsers/pcap.py`, `netanalysis.py` | tshark (GPL) redistribution is LR |
| Executables: PE/ELF, capa, FLOSS, YARA, ATT&CK mapping | V | `parsers/executable.py`, `engine/flare.py`, `malware.py` | No malware corpus, so false negatives are unmeasured |
| Documents (PDF/qpdf, ExifTool) | V | `docagents.py`, `analysis/qpdf.py` | — |
| Email (EML/MBOX) | I (synthetic fixtures) | `parsers/mailmsg.py`, `emailagents.py`, `docs/EMAIL_NETWORK_LOGS.md` | Real mail-store validation missing; PST/OST and `.msg` not supported; attachments hashed and identified, not extracted |
| Cloud and identity logs (CloudTrail, GCP audit, Google Workspace, Okta, Entra sign-in and audit, Azure Activity, M365 UAL) | I (synthetic fixtures in each documented export shape) | `parsers/cloudlogs.py`, `cloudagents.py`, `docs/CLOUD_FORENSICS.md` | Offline exports only (no live API connectors: they need a credential vault); real-tenant export validation missing |
| VPN, firewall, DNS, proxy logs (Zeek, BIND, Squid, netfilter, Cisco ASA, FortiGate, OpenVPN) | I (synthetic fixtures in each documented layout) | `parsers/netlogs.py`, `netlogagents.py`, `docs/EMAIL_NETWORK_LOGS.md` | Real device-export validation missing; other vendors (Palo Alto, Check Point, Windows DNS debug, W3C proxy) not supported |

## 3. Investigation engine and agents

| Capability | Status | Where | Gap |
|---|---|---|---|
| Deterministic engine: policy, scheduler, retries, cancellation, hash-chained task events | V | `engine/runtime.py`, `policy.py`, `orchestrator.py` | — |
| Agent contract (capabilities, JSON schemas, permissions, concurrency) | V | `engine/agents.py` | — |
| Specialist agents: integrity, malware, disk, Windows, Linux, network, memory, documents, timeline, correlation, reporting | I | `builtin.py`, `winagents.py`, `linuxagents.py`, `malware.py`, `flare.py`, `memanalysis.py`, `netanalysis.py`, `timeline.py`, `correlate.py`, `report.py` | Cloud log agent added (L5). Agents for threat intel, IR, hunting and endpoint are missing |
| Investigation planning by content classification | V | `engine/investigate.py`, `classify.py` | — (coverage and missing-evidence review added in L6, see the manager row) |
| Investigation Manager (plan, coverage, gaps, next-evidence recommendations, cross-evidence pivots) | V (unit + integration + e2e) | `investigate.py` plans; `engine/manager.py` reviews every finished request (`manager_review` in the report, console review card); `docs/INVESTIGATION_MANAGER.md` | Rule-based recommendations only; no automatic collection; per-request, not per-case |
| AI interpretation clearly separated (`ai_assisted` agents may only produce hypotheses) | I | `AgentSpec.ai_assisted`, `results.py` | No LLM provider is integrated; off by default (decision) |
| Findings carry the evidence ref, tool, run id and basis | V | `results.py` `EvidenceRef`, observations | — |
| Fact / observation / hypothesis / finding distinction, explanation per finding | V | `results.py`; `engine/rule_catalog.py` (every emitted rule catalogued, enforced by a test); `findings[].explanation` in the report | — |

## 4. Intelligence and graph

| Capability | Status | Where | Gap |
|---|---|---|---|
| Normalized artifacts, entities, relationships with provenance; verified vs inferred labels | V | `graph/`; `epistemic` on relationships and memberships, `link` on engine correlations | — |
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
| Incident timeline and report (JSON/HTML with hash) from recorded data | V | `build_report`, `report_html`; included in the signed case export (docs/EXPORT.md) | Trusted timestamps (RFC 3161) |
| Post-incident review, lessons learned, follow-ups; close rules | V | `check_close` | — |
| Console: queue, detail, approvals, playbooks, review | V | apps/web `/incidents`, web e2e step | — |
| Legal hold, retention, secure disposal | V | docs/RETENTION.md, tests/unit/test_retention.py, tests/api/test_api_retention.py | — |

## 6. Threat hunting (pre-launch scope)

| Capability | Status | Where / evidence | Gap |
|---|---|---|---|
| Hypothesis hunts from a library: validated at load against positive and negative examples, SHA-256 recorded, definition copied at creation | V | `hunting.py`, `deploy/hunts/` (9 hunts), `service_hunt.py`, docs/THREAT_HUNTING.md, tests/unit/test_hunting.py | Library is small; it grows with L5 data types |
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

| Capability | Status | Where / evidence | Gap |
|---|---|---|---|
| Offline endpoint artifact analysis (Windows/Linux artifacts uploaded as evidence) | I | engine adapters | — |
| Endpoint enrollment: single-use expiring tokens (hash only), endpoint credentials (hash only), inventory, heartbeat, revocation | V | `fleet.py`, `service_fleet.py`, migration 0016, tests/unit/test_endpoints.py, tests/api/test_api_endpoints.py | Endpoints are global to the deployment (no per-team scoping until organisations land in L7) |
| Governed collection: reviewed profiles only (file globs, no commands or free paths), per-file and total limits, approval for personal-data profiles (two-person rule), cancel, 24 h expiry, audit | V | `deploy/collectors/` (8 profiles), API and agent tests, web e2e step | Profiles are file collection only; registry hives, the systemd journal and locked Windows files are not collected (stated per profile) |
| Signed jobs: Ed25519 over a canonical body naming the profile SHA-256; the agent pins the key at enrollment and refuses altered, misaddressed, expired or catalogue-mismatched jobs | V | `JobSigner`, agent `check_job`, test_07 in tests/api/test_api_endpoints.py | The job key is per deployment, created on first use (0600); key rotation is not built |
| Collected files enter as evidence through the normal ingest path: declared hash checked, custody names endpoint, profile and source path; manifest compared with what arrived | V | `endpoint_upload`, `endpoint_complete` | — |
| Reference agent: reads files only, no listening socket, no symlink following, private spool, HTTPS (HTTP only to loopback) | I | `apps/endpoint-agent/argus_endpoint.py`; exercised on Linux by the API test and web e2e | Tested on Linux only. Windows and macOS runs, service installation and packaged binaries are not done |
| Signed agent packages and updates | M | — | Needs the owner's signing key (final signing phase), same rule as the release key |
| Live response: process list and network connections (read-only snapshots) | I | `argus_endpoint.py` (`process_list`, `network_connections`), `fleet.py` (`snapshots`), `parsers/proclist.py`, `parsers/netconns.py`, `linuxagents.py` | Linux only; built from /proc by the agent with no command run and no environments read; needs a second examiner's approval. Windows/macOS not built |
| Linux login records (`wtmp`/`btmp`/`utmp`): logins, failed logins, boots; zeroed records and time reversals left by log wipers | I | `parsers/utmp.py`, `linuxagents.py` | glibc 64-bit layout only (not 32-bit or musl); the file's role is inferred from its records, not its name; a wiper that compacts the file leaves no trace here |
| Live response: memory acquisition, containment | M | — | Not built. There is deliberately no remote shell |
| Endpoint isolation and other high-impact actions behind policy and two-person approval | P | Approval model is V (L2); `endpoint.action` is licensed but has no implementation | No action is dispatched to endpoints. Needs a reviewed, OS-specific design before it is built |

## 8. Enterprise

| Capability | Status | Where | Gap |
|---|---|---|---|
| Local accounts, Argon2id passwords, sessions, lockout, revocation | V | `passwords.py`, `session_auth.py` | — |
| Deny-by-default RBAC, separation of duties (admin/examiner, plus a seatless `service` role for the runner that cannot be given case access), case membership | V | `auth.py`, tests/security/test_authorization.py `ServiceRole` | More roles (viewer, lead, responder, hunter) are missing (L1) |
| MFA (TOTP + recovery codes) | V | `mfa.py`, `session_auth.py`, migration 0017, docs/MFA_SSO.md, tests/unit/test_mfa.py, tests/api/test_api_mfa_sso.py, console e2e | No policy that forces a factor on a role; no WebAuthn; no QR code on setup |
| SSO (OIDC code flow + PKCE, admin-linked accounts, local roles) | P | `oidc.py`, `service_identity.py`, console `/auth/oidc/callback` | Tested against a loopback test provider only. A real IdP test is **B** (needs a customer or dev tenant). No SAML, no SCIM |
| Organizations / multi-tenancy | D | — | **Decided (owner, 2026-12): one install per customer.** Isolation is the deployment boundary; in-instance organisations are deferred and the `orgs` feature flag grants nothing yet. |
| Tamper-evident audit + export | V | hash chain, `/v1/audit/events`, signed case export with a standalone verifier (docs/EXPORT.md) | Trusted timestamps; HSM/KMS-held signing key |
| Retention, legal hold, two-person disposal with certificate | V | `service_retention.py`, migration 0014, docs/RETENTION.md | Media sanitisation and backup expiry are operator duties (documented) |
| Backup / restore | V | `deploy/docker/backup.sh`, `deploy/docker/restore_drill.sh` (seed, back up, destroy, restore, re-verify; corruption self-test) | PITR/WAL archiving; restore across PostgreSQL major versions |
| Upgrades and migrations | V | `scripts/pg_migrate.sh` (checksum-pinned) | — |
| Support diagnostics without evidence | V | `service_support.py`, `POST /v1/support-bundle`, CLI `support-bundle`, System page (docs/SUPPORT_BUNDLE.md) | No log collection (deliberately) |

## 9. Commercial

| Capability | Status | Gap |
|---|---|---|
| Signed offline licence, editions, seats, entitlements, 7-day trial, expiry → read-only | V | L1 done: docs/LICENSING.md; unit, API, PG and web e2e tests. A vendor production key is the owner's action. |
| Billing (Paddle), modular, vendor-side | V | L7e done: `services/billing` (Paddle signature verification checked against the official SDK's test vector, append-only idempotent ledger, licences issued only from the price map), docs/BILLING.md, tests/billing. Automated licence delivery to customers is not built. The Paddle account, live secrets and the vendor key are **B**; terms of sale are **LR**. |
| Website (product, pricing, downloads, docs, legal) | P | L7f: static site (`scripts/build_site.py`, docs/WEBSITE.md). Every claim must map to a V row or the build fails, and the limits page is generated from this ledger. Contact-sales pricing; the release gate refuses placeholders and unreviewed legal pages. No public documentation page yet. Privacy and terms texts are **LR**; domain and hosting are **B** (owner). |
| Desktop apps (Windows, macOS, Linux) | P | L7g: Linux workstation bundle (`scripts/package_workstation.sh`, docs/WORKSTATION.md). `ARGUS_ENV=workstation` mode, loopback only. The smoke test passed on Python 3.11, 3.12 and 3.13. Browser-based: no native window, auto-update or system service. Analysis tools are not bundled. Windows and macOS are **M** (each needs an isolation backend); their code signing is **B** (the owner's certificates). Bundle signing happens at the final step. |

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
| SBOM (CycloneDX 1.5 from the built images, docs/SBOM.md) | V | L7b |
| Vulnerability gate on the SBOM (offline OSV matching, waivers, docs/SBOM.md) | I | L8d; real-data run on this host, a product-image run is part of each release |
| Signed container images | M | L7 (signing at the end) |

## 12. Playbooks (end-to-end, tested)

| Playbook | Status | Gap |
|---|---|---|
| Ransomware, account compromise, malware, network intrusion, endpoint investigation, containment and recovery | V as response workflows (validation, approvals, closing, report tested through the API) | Endpoint file collection is available (L4) as a separate request; playbook tasks do not trigger it automatically. Cloud logs can be analysed as evidence (L5); playbook tasks do not start that analysis automatically. Containment steps stay guided manual steps, and the playbook says so |
| Threat hunting | V for hunts over recorded data (library, query and IOC hunts; web e2e) | A hunt covers what was ingested and investigated. Endpoint data reaches a hunt by collecting it (L4) and investigating it; hunts do not query endpoints live |

## Build order (dependency-aware)

1. **L1** Licensing and entitlements, plus roles. Every later module is gated by edition, so this comes first.
2. **L2** Incident response: incidents, playbooks, tasks, an approval model for actions, legal hold and retention.
3. **L3** Threat hunting: hunts over the normalized artifacts, IOC sets, ATT&CK coverage.
4. **L4** Endpoints: enrollment, collectors, signed jobs, and approved actions through the L2 approval model.
5. **L5** Cloud, SaaS and identity logs as evidence types, with identity detections. They feed L3 hunts. **Done** (offline exports). **L5b Done**: email (EML/MBOX) and VPN, firewall, DNS and proxy logs as evidence types with record-referenced rules, timeline events, 3 hunts and IOC coverage (`docs/EMAIL_NETWORK_LOGS.md`).
6. **L6** (done: manager review, explanation records, verified/inferred labels; dynamic-analysis VM interface not built, see INVESTIGATION_MANAGER.md) Investigation manager (coverage and missing evidence), unified graph labels, explanation records, dynamic-analysis VM backend interface.
7. **L7** MFA/OIDC/orgs, website, desktop shell, billing provider, SBOM, backup/restore test, support bundle. **L7a done**: TOTP MFA and OIDC single sign-on (docs/MFA_SSO.md). **L7b done**: restore drill (docs/DOCKER.md) and SBOM (docs/SBOM.md). **L7c done**: support bundle without evidence (docs/SUPPORT_BUNDLE.md). **L7d done**: signed case export (docs/EXPORT.md) and a gating PostgreSQL CI job. **L7e done**: Paddle billing webhooks and licence issuance (docs/BILLING.md). Organisations: deferred by decision (one install per customer). **L7f**: website built from the ledger (docs/WEBSITE.md). **L7g**: Linux workstation bundle, `workstation` mode, a seatless `service` role for the runner, and a runner that waits for a licence instead of crashing (docs/WORKSTATION.md).

Decisions:
- **Deployment-per-customer** is the primary tenancy model: self-hosted, or a dedicated cloud instance. It is the strongest separation for
  evidence. In-instance organizations (L7) add a second boundary and do not replace it.
- **Licences** are verified offline with a vendor Ed25519 public key. The vendor private key never enters this repository. Tests use
  ephemeral keys, and production keys are configured by the owner, like the release key.
- **No LLM** decides findings. An optional AI explainer may only produce labelled hypotheses that reference recorded evidence.
