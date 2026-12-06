# Support bundle

A support bundle is a JSON document an administrator can send to the vendor when they ask for help. It helps diagnose a deployment
without giving the vendor any evidence or case content.

## How to create one

- Console: **System → Create support bundle** (administrators). The whole document is shown on the page, with its SHA-256. Read it,
  then **Download** it.
- API: `POST /v1/support-bundle` (permission `support.bundle`, administrators only).
- CLI: `python -m argus_core.cli support-bundle > bundle.json` with an administrator session. With Docker Compose:
  `docker compose -f deploy/docker/compose.yaml exec api python -m argus_core.cli support-bundle` after `login`.

ARGUS uploads nothing. The administrator decides whether to send the file, and how.

## What it contains

| Section | Contents |
|---|---|
| `runtime` | Python version, operating system name, kernel release and CPU architecture, `ARGUS_BUILD_REVISION` if set |
| `configuration` | Whether a licence is required, the retention period, the upload limit, how analysis runs, whether a second-factor key and single sign-on are configured, the authenticator type |
| `schema` | Database backend, and on PostgreSQL whether the applied migrations match this build (the error lists migration numbers only) |
| `licence` | State, plan, edition, deployment, licence id, validity dates, seat and case limits, the document's SHA-256. **Not** the customer name |
| `usage` | Number of accounts (total, disabled, per role, with an active second factor), cases, evidence items, total evidence bytes, items per state |
| `integrity` | Audit chain result (entries, anchored, where it breaks), anchor log errors, and the store reconciler's result as counts of finding codes. No object names |
| `tools` | Each analyzer tool: integrated, state, available, version |

## What it never contains

Evidence content, file names and hashes; case names, descriptions and members; findings, reports and timelines; usernames and account
identifiers; the licence's customer name; IP addresses, host names and file system paths; tokens, passwords, keys and connection strings.

This is enforced in three ways:
1. The bundle is built from an allow-list of fields. Nothing is copied wholesale from the database or the configuration.
2. Before it is returned, the service scans it for credential-like values (connection strings, private-key headers, bearer tokens,
   sealed second-factor secrets, recovery-code hashes). If one is found, no bundle is returned.
3. `tests/api/test_api_support_bundle.py` seeds a case, a description, a file name and evidence bytes that are easy to recognise. It then
   searches the whole bundle for each of them, and for the evidence id and hashes, every username and account id, the passwords, the
   session tokens and the data directory.

Creating a bundle is recorded in the audit log (`support_bundle_created`) with the document's SHA-256. Later you can show exactly which
document was produced.

## Limits

- The counts themselves can be sensitive in some settings (for example, the number of cases). Review the document before sending it.
- The bundle has no logs. If the vendor asks for logs, review them separately: API logs contain request ids, operations, actors and
  client IP addresses.
