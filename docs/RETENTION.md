# Legal hold, retention and disposal

ARGUS keeps evidence until an organisation decides, under its own policy, to dispose of it. This module records that decision and enforces
it. Nothing is deleted automatically.

## Configuration

| Variable | Meaning |
|---|---|
| `ARGUS_RETENTION_DAYS` | Days a case must stay `closed` before its evidence may be disposed of (1–36500). **Unset means disposal is disabled**, and evidence is kept indefinitely. |

Choosing the retention period is a legal and business decision for each customer: regulatory, contractual and litigation obligations
differ. ARGUS does not choose one.

## Legal hold

- An administrator places or releases a hold on a case, always with a reason and optionally a matter reference.
- Holds are append-only events (`legal_holds`), each audited (`legal_hold.place`, `legal_hold.release`).
- Case members can see a case's hold state and history. Administrators manage holds without access to case content.
- A held case cannot be disposed of. The hold is checked at request, at approval and again at execution, so a hold placed at any point
  stops a disposal in progress.

## Eligibility

A case is eligible for disposal only when all of these are true:
1. a retention period is configured;
2. the case is `closed`, and it was closed at least the retention period ago (reopening and closing again restarts the clock);
3. it is not on legal hold;
4. it has no open incident;
5. it has not been disposed of already.

`GET /v1/retention` shows every case's eligibility and the reasons blocking it, as metadata only: no case name, description or evidence
content.

## Two-person disposal

1. An administrator requests disposal with a reason. The request records its basis: the retention period, when the case was closed,
   when it became eligible, and the item count and size.
2. A **different** administrator approves it, or rejects it with a reason. A deployment with a single administrator therefore cannot
   dispose of evidence, by design.
3. An administrator executes the approved request. Eligibility is checked again first.
4. Execution writes one `evidence_disposals` row per item (id, SHA-256, size) and the `executed` event **in one transaction, before any
   byte is removed**. Then the object directories are deleted. Bytes are never gone without a record.
5. If a removal fails, the request reports `bytes_remaining`. Executing again removes what is left, and `storecheck` reports
   `disposed_bytes_remain` until then.

Every step is in the hash-chained audit log: `retention.disposal_requested`, `_approved`, `_rejected`, `evidence.disposed`,
`retention.disposal_executed`, `_bytes_removed`.

## After disposal

- The case, its evidence records with their hashes, custody history, analysis results, findings, reports and the audit chain **remain**.
- Any attempt to read the bytes is refused with `410 evidence_disposed`: verification, analysis, classification, parsing and worker jobs.
  This is not an integrity failure, and the item is not quarantined.
- No new evidence can be added to a disposed case.
- `storecheck` does not report disposed items as missing bytes.

## Disposal certificate

`GET /v1/disposals/{id}` returns `argus-disposal-certificate/1` once the request is executed. It lists the request, its basis, who approved
and who executed it, and every item with its SHA-256 and size. The certificate's own SHA-256 is computed over canonical JSON, so the same
records always give the same hash.

## What this does not do

These are stated plainly so that no one overstates what disposal achieves:
- **Deletion is a filesystem operation.** It does not sanitise the physical medium. On SSDs, copy-on-write filesystems and snapshots,
  deleted blocks may survive. Use encrypted volumes and destroy their keys, or follow your media-sanitisation procedure (for example
  NIST SP 800-88).
- **Backups are not touched.** Copies of the object store in backups expire under the backup retention policy, which the operator must
  align with this one.
- **Derived data in the database is kept**: analysis results, extracted indicators, findings and report text. This is deliberate,
  because the audit chain and the case record depend on it. If a regulation requires erasing derived personal data as well, that is a
  separate, database-level procedure that this module does not perform.

## Tests

- `tests/unit/test_retention.py`: eligibility, holds at every stage, the two-person rule, record-before-delete, refusal of disposed
  evidence, a failed removal with storecheck and retry, and certificate determinism.
- `tests/api/test_api_retention.py`: the same over HTTP, including 410, admin-only access and the metadata-only overview.
- `tests/security/test_authorization.py`: the permission matrix.
- `tests/integration/test_postgres_migrations.py`: append-only enforcement (migration 0014).
- Web e2e: the retention page reports truthfully that disposal is disabled when no period is configured.
