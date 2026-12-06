# Licensing, plans, trial and entitlements

ARGUS licences are **signed offline documents**, verified on the customer's own server. They never phone home, so they work
in air-gapped labs. Enforcement lives in the service layer (`EvidenceService._authorize`), so the API, the CLI and the console cannot
disagree. A UI that hides a button is never the control.

## Plans

| Plan | Modules (features) | Examiner seats | Cases |
|---|---|---|---|
| `trial` | all | 3 | 10 |
| `individual` | dfir, malware, reporting, incident_response, threat_hunting | 1 | unlimited |
| `professional` | individual + endpoints, cloud_logs, api, branding | 1 | unlimited |
| `team` | professional + multi_user | 10 | unlimited |
| `enterprise` | all, including sso and orgs¹ | as licensed | unlimited |

¹ `orgs` grants nothing yet. The owner chose one install per customer (2026-12); in-instance organisations are deferred.

A licence may override `features`, `seats` and `max_cases` within these vocabularies; the signature covers every field.
Administrators never use a seat. The trial lasts **at most 7 days**. The verifier rejects a longer trial even when it is correctly signed.
There is no self-issued trial: a client-side trial counter is trivially reset, so trials are issued by the vendor service like any
other licence.

## States

| State | When | Writes |
|---|---|---|
| `active` | a valid licence, inside its validity window | allowed per plan |
| `expired` | after `not_after` | **read-only** |
| `clock_rollback` | the clock is more than 24 h behind the newest audit entry | **read-only** until the clock is fixed |
| `invalid` | the stored licence no longer verifies, or it is not valid yet | **read-only** |
| `unlicensed` | production (`ARGUS_ENV=production`) with no licence | **read-only** |
| `development` | development mode with no licence | allowed; the console shows "not for production use" |

Read-only means: no new cases, evidence, analyses, investigations, findings, reviews, reports or correlation requests.
These **always** keep working: reading everything, re-verifying evidence integrity, the custody and audit chains, account
administration, case access administration and installing a licence. Licensing never deletes or hides data. Every refusal is
written to the audit chain as `license_denied`.

Seats: creating, enabling or promoting an examiner beyond the licensed seat count is refused (`402 license_seats`).
Existing accounts are never disabled because of licensing.

## Trust anchors

- `packages/core/argus_core/license_keys.txt` holds the vendor's Ed25519 **public** keys for a release build. It is empty in this
  repository.
- When it holds a key, `ARGUS_LICENSE_PUBLIC_KEYS` is **refused**. Otherwise an operator could trust a key of their own and sign their own
  licence.
- Development and CI builds have no embedded key and accept `ARGUS_LICENSE_PUBLIC_KEYS`. Tests generate ephemeral keys.
- The vendor **private** key never enters the repository, CI or a customer deployment. Like the release owner key, the owner creates it
  on their own machine with `scripts/license_issue.py keygen`. The tool refuses to write it inside a git working tree, encrypts it with a
  passphrase and writes it mode 0600.

Limit: a customer who controls the server and modifies the ARGUS code can remove any software check. Offline licensing makes misuse
deliberate and detectable (tampered documents fail verification, and installations are recorded in an append-only table and the audit
chain). It is backed by the licence agreement, as is usual for self-hosted security software.

## Operations

```
# vendor, once (owner's machine, outside the repository):
scripts/license_issue.py keygen --key-id vendor-2027 --out ~/argus-vendor/license-signing.pem   # prints the public key line
# vendor, per customer:
scripts/license_issue.py issue --key ~/argus-vendor/license-signing.pem --key-id vendor-2027 \
    --license-id L-0001 --customer "Example Corp" --plan team --days 365 > example-corp.lic
scripts/license_issue.py trial --key ... --key-id vendor-2027 --license-id T-0001 --customer "Prospect Ltd" > trial.lic
# customer: console -> Licence -> paste -> "Verify and install", or POST /v1/license {"document": "..."}
```

Billing (Stripe, Paddle) runs on the vendor side. It issues and renews these documents, so customer instances contain no billing code
and no payment data. The vendor service is part of L7 (docs/LAUNCH_PROGRAM.md).

## Tests

- `tests/unit/test_licensing.py`: tampering with any field, untrusted and forged keys, strict structure, the 7-day trial cap, the
  state machine, clock rollback, feature gates, embedded-key precedence and the issuing tool (including the refusal to write keys
  into the repository).
- `tests/api/test_api_license.py`: the real HTTP API in production mode, from unlicensed read-only, through admin-only install and refusal of
  tampered, forged and expired documents, to audit entries, seat limits, expiry to read-only with data still readable, renewal and clock
  rollback.
- `tests/security/test_authorization.py`: the role matrix includes `license_status` (everyone) and `install_license` (admin).
- `tests/integration/test_postgres_migrations.py`: migration 0012 on PostgreSQL 16, with append-only triggers and checks.
- Web e2e: the licence page renders the server's real state.

## Paid licences from billing

Paid licences can be issued automatically from Paddle subscriptions by the vendor billing service (docs/BILLING.md). It uses the same
format and the same vendor key, and it never issues `trial` licences.
