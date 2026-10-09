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
| T7 | Cross-case data access | Case membership checks on every query, RBAC | authorization tests |
| T8 | Credential theft or brute force | Argon2id hashing, lockout/rate limits, short-lived tokens | auth tests |
| T9 | Fabricated results injected into the DB | Ingest requires real job id, tool, raw output hash; schema validation | plugin test kit |
| T10 | Data exfiltration by analyzer | No network in sandbox; external lookups disabled by default | network tests |
| T11 | Supply chain (tools, images, dependencies) | Pinned versions and hashes, SBOM, license and vuln scan | CI |
| T12 | Unsupported claims in reports | Report text generated from Capability Registry and findings only | report tests |

## Out of scope / residual risk
Collection before ingestion (hence ARGUS Acquire); legal admissibility, which depends on
jurisdiction and procedure; compromise of the host OS or container runtime.
