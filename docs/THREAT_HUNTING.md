# Threat hunting

A hunt tests a hypothesis against what a case has **recorded**. ARGUS runs it over two kinds of data:
- **graph artefacts**: typed, schema-validated statements built from evidence, such as files with their hashes and names;
- **completed investigations**: the findings, timeline events and indicators that the engine recorded.

A hunt collects nothing, runs no code, queries no endpoint and looks nothing up online. To hunt over endpoint data, collect it first
(docs/ENDPOINTS.md), investigate it, then hunt: the collected files are ordinary evidence of the case.

## Hunt sources

| Kind | Where the definition comes from | Fixed at creation |
|---|---|---|
| `library` | `deploy/hunts/*.yml`, shipped with the build | The query, required data, version and the SHA-256 of the file are copied into the hunt, so a later library change never alters what an old run meant |
| `query` | A query written by the examiner | It is validated, then stored |
| `ioc` | An IOC set imported into the same case | The set id, the SHA-256 of the imported text and the IOC count are stored |

### Library hunts

Each file declares:
- `id`, `version`, `title`, `hypothesis`;
- `attack` (ATT&CK technique ids);
- `requires` (the data the hunt needs);
- `query`;
- `false_positives` and `next_steps`;
- `validation`, with positive and negative example records.

A hunt **does not load** in either of these cases:
- a positive example does not match, or a negative example does;
- the file has a missing or unknown key.

The shipped library has 13 hunts:

| Id | Title | ATT&CK |
|---|---|---|
| `account_created` | Local account created | T1136.001 |
| `cloud_logging_disabled` | Cloud audit logging changed or disabled | T1562.008 |
| `cloud_privilege_grant` | Cloud privilege, credential or role grant | T1098 |
| `cloud_signin_no_mfa` | Cloud or identity-provider sign-in without MFA | T1078.004 |
| `known_tool_execution` | Execution of dual-use or offensive tools (Prefetch) | T1569.002, T1003, T1567 |
| `log_cleared` | Windows event log cleared | T1070.001 |
| `logon_after_failures` | Successful logon after repeated failures | T1110 |
| `mail_forwarding_rule` | Mailbox forwarding or redirect configured | T1114.003 |
| `risky_downloads` | Browser download of executable or script files | T1105 |
| `service_user_writable` | Service installed from a user-writable location | T1543.003 |
| `sigma_high` | High or critical Sigma detections | T1059 |
| `sudo_use` | Privilege elevation with sudo | T1548.003 |
| `suspicious_shell_history` | Suspicious commands in shell history | T1059.004 |

`GET /v1/hunt-library` lists the library with each file's hash.

### Query language

```json
{"source": "event", "type": "auth.*", "all": [{"field": "data.ip", "op": "cidr", "value": "203.0.113.0/24"}]}
```

- `source`: one of these:
  - `artifact` (fields are checked against the artefact schema);
  - `event`, which has `kind`, `description`, `source_field` and `data.*`;
  - `finding`, which has `title`, `detail`, `severity`, `kind` and `data.*`, and whose type is the rule id;
  - `indicator`, which has `value`.
- `type`: a name, or a prefix ending in `*`.
- `all` or `any`: 1 to 20 conditions.
- Operators: `eq`, `ne`, `contains`, `startswith`, `endswith`, `in`, `contains_any`, `endswith_any`, `exists`, `cidr`, `gte`, `lte`.
  Add `"case": "insensitive"` for case-insensitive string matching.
- No regular expressions (so no ReDoS), no code and no network access. An unknown field, operator or artefact attribute is
  **refused**. It is never silently ignored.

### IOC sets

`POST /v1/cases/{case_id}/ioc-sets` imports one of three formats:
- **CSV**: `type,value[,note]`.
- **STIX 2.1** bundle. Only `indicator` objects whose pattern is one equality comparison on one of these: a file hash, a file name, an
  IPv4/IPv6 address, a domain, a URL, an e-mail address or a user account.
- **MISP** event. Supported attribute types: md5, sha1, sha256, ip-src/dst, domain, hostname, url, filename, email-src/dst and
  target-user.

Supported IOC types: sha256, sha1, md5, ip, domain, url, filename, user, email.

Import rules:
- Values are normalised: hashes are lower-cased and length-checked, IPs are parsed, domains are lower-cased.
- Duplicates are merged.
- Every entry that cannot be used is stored in `unsupported` with its reason. Nothing is dropped silently.
- The SHA-256 of the imported text is recorded.
- The API limits JSON bodies to `ARGUS_API_MAX_JSON_BYTES`, 1 MiB by default. The parser accepts up to 5 MiB and 10,000 IOCs.

## Running a hunt and reading the result

`POST /v1/hunts/{id}/runs` stores every run with its full result. A run has one of three statuses:

| Status | Meaning |
|---|---|
| `matches` | At least one record matched |
| `no_matches` | The needed data exists and nothing matched. This means no match **in the covered data** only |
| `no_data` | None of the data the hunt needs exists in the case. The result says nothing either way |

Each run also records:
- **coverage**: which required data was present (with record counts) and which was missing. Partial coverage is visible. For example,
  the account-creation hunt on Linux-only data shows that Windows events are missing.
- **assurance** for each match:
  - `exact`: an equal value in a typed field;
  - `text`: a substring in free text, which is weaker and gives more false positives.
- what was examined: the number of artefacts, and which investigations, by request id.
- a fixed note:
  - Engine timelines are bounded per evidence item, so an event hunt sees the recorded sample, not every line of the source log.
  - Evidence that is not ingested or not investigated is not covered.

At most 2,000 matches are stored per run. `truncated` says whether more were found.

## Conclusions, escalation, ATT&CK coverage

- **Conclude** a hunt as `confirmed`, `refuted` or `inconclusive`:
  - A conclusion needs a recorded run and a written rationale.
  - A concluded hunt cannot run until it is reopened, which also needs a reason.
- **Escalate** a hunt to open an incident:
  - The incident has category `hunt`, is in the same case and is linked to the hunt.
  - This needs incident write permission as well.
  - A hunt is escalated at most once.
- **ATT&CK coverage** (`GET /v1/cases/{id}/attack-coverage`) lists techniques from two sources:
  - the latest run of each hunt in the case;
  - engine findings that carry technique ids (Sigma and capa).

  A technique that does not appear was neither hunted nor detected. **That is not evidence that it did not happen.**

## Security and records

- Permissions:
  - `hunt.read`, `hunt.write` and `hunt.run` are granted to examiners.
  - Administrators have none of them: hunts read case content.
  - Every call is checked against case membership.
- Licensing: `hunt.write` and `hunt.run` need the `threat_hunting` feature. Every edition includes it. An expired or missing licence
  makes hunting read-only.
- Storage: four append-only tables (`ioc_sets`, `hunts`, `hunt_events`, `hunt_runs`), migration 0015 in PostgreSQL. They are protected
  by triggers that reject update, delete and truncate.
- Audit: every write is in the hash-chained audit log, as `hunt.ioc_set_imported`, `hunt.created`, `hunt.run`, `hunt.note`,
  `hunt.concluded`, `hunt.reopened` and `hunt.escalated`.

## What this does not do

- It does not query endpoints live, and it hunts only in cloud and identity logs that were ingested as evidence and analysed (`docs/CLOUD_FORENSICS.md`); it never calls a cloud API.
- It does not run online threat-intelligence lookups or enrichment. Adding them needs an explicit opt-in design that never sends evidence
  out.
- Hunt false-positive and false-negative rates are not measured, because no labelled corpus exists. Library hunts are checked only
  against their own examples.

## Tests

- `tests/unit/test_hunting.py`:
  - IOC parsing for all three formats;
  - query refusal and operators;
  - library validation;
  - service-level hunts over a **real** engine investigation of a synthetic auth log;
  - `no_data` against `no_matches`;
  - lifecycle, case scoping, ATT&CK coverage, audit, append-only storage and licence gating.
- `tests/api/test_api_hunting.py`: the same over HTTP, with a real `EngineRunner`.
- `tests/security/test_authorization.py`: the permission matrix.
- `tests/integration/test_postgres_migrations.py` and `test_postgres_repository.py`:
  - migration 0015;
  - append-only triggers and check constraints;
  - every hunt statement prepared on a real PostgreSQL server.
- Web e2e:
  - a library hunt matches the synthetic intrusion's account creation;
  - a Windows hunt on the same case reports `no data`.
