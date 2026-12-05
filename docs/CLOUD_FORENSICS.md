# Cloud, SaaS and identity log forensics

ARGUS analyses **exported** cloud, SaaS and identity audit logs as ordinary case evidence:
- upload the export file;
- it is hashed and recorded in chain of custody like any other evidence;
- an investigation classifies it by content and runs the cloud log agent.

ARGUS never contacts a cloud API. Live connectors would have to store tenant credentials, which needs a credential vault design; they are
**not built**.

## Supported exports

| Source | Recognised by | Containers |
|---|---|---|
| AWS CloudTrail | record keys `eventVersion` and `eventSource` | `{"Records": [...]}` files, JSON arrays, JSON lines |
| Google Cloud Audit Logs | `protoPayload` of type `google.cloud.audit.AuditLog` | JSON lines (Logging export), JSON arrays |
| Google Workspace Admin SDK Reports | `kind: admin#reports#activity`; one event per `events[]` entry | `{"items": [...]}` API responses |
| Okta System Log | keys `eventType` and `published` | JSON arrays, JSON lines |
| Microsoft Entra ID sign-in logs | Graph `signIns` keys, or Azure Monitor `category: SignInLogs` | `{"value": [...]}`, JSON arrays, JSON lines |
| Microsoft Entra ID audit logs | Graph `directoryAudits` keys, or `category: AuditLogs` | as above |
| Azure Activity Log | `operationName`, `resourceId`, `caller` | JSON arrays, JSON lines |
| Microsoft 365 Unified Audit Log | `Workload`, `Operation`, `CreationTime` | JSON, or the CSV export whose `AuditData` column holds the record |

Recognition uses the content only, never the file name. The classifier returns evidence type `cloud_audit_log` with a signature naming the
source, for example `cloud_aws_cloudtrail`. The investigation family is `cloud_log`.

A file may mix sources: each record is recognised on its own.

The following are **counted and reported, never interpreted**:
- records that are not JSON objects;
- records that match no source;
- CSV rows whose `AuditData` is not valid JSON.

## Normalised event

Every record becomes one event (a Workspace activity becomes one event per entry in `events[]`) with these fields:
- `source`, `time`, `time_zone`, `action`, `service`;
- `actor`, `actor_type`, `ip` (the port is removed), `user_agent`;
- `outcome` (`success`, `failure` or `unknown`), `error`, `mfa` (`true`, `false` or unknown), `target`, `region`, `category` (`signin` or
  `activity`);
- `params`: an allowlist of identifiers that rules need, such as user, role, policy and trail names, and inbox-rule forwarding targets;
- `record`: the 1-based record number in the file.

Request bodies are **not** copied. A password in `CreateLoginProfile`, for example, never reaches results. Values are capped at 200
characters.

Time handling:
- Timestamps with an explicit zone are used as written. GCP's nanoseconds are cut to microseconds.
- Microsoft 365 `CreationTime` has no zone suffix. Microsoft documents it as UTC, so it is read as UTC (`time_zone: utc_documented`) and the
  result says so.
- Any other time without a zone is **not** placed on the timeline (`time_zone: none`), and a warning counts how many there were.

Limits:
- 64 MiB per file;
- 200,000 records (the result is `partial` beyond that, with a warning);
- 50,000 events returned to the agent.

## Detections

Rules are deterministic, and every finding cites the record numbers it rests on.

| Rule | Severity | What it means | Known benign causes (stated in the finding) |
|---|---|---|---|
| `cloud_password_spray` | high | ≥ 5 distinct accounts failed to sign in from one address | Shared egress (VPN, proxy, NAT) |
| `cloud_brute_force` | medium | ≥ 10 failures against one account from one address | Misconfigured client |
| `cloud_success_after_failures` | high | A successful sign-in from an address after ≥ 5 failures from it | A user mistyping, though rarely 5 times |
| `cloud_signin_no_mfa` | medium | A successful sign-in recorded as single-factor | Exempt accounts; MFA policy is not visible in the log |
| `cloud_mfa_fatigue` | high | ≥ 3 denied or failed MFA prompts for one account (Okta push deny/verify failures, Entra 500121/50074) | User error |
| `cloud_aws_root_activity` | high | The AWS root user signed in or acted | Rare legitimate account tasks |
| `cloud_logging_disabled` | high | Trail, sink, flow log, detector, recorder or diagnostic-setting deletion or change; M365 audit configuration | Routine reconfiguration (UpdateTrail, PutEventSelectors, UpdateSink) |
| `cloud_privilege_change` | medium, or high if an administrator role or policy is involved | IAM users, keys, login profiles and policies; GCP SetIamPolicy and service-account keys; Entra role membership, app credentials and consent; Okta privilege grants, API tokens and MFA resets; Workspace role assignment; Azure role assignments | Normal administration |
| `cloud_mail_forwarding` | high | Inbox rule with ForwardTo / RedirectTo, or mailbox forwarding address | Permitted forwarding |
| `cloud_access_denied_burst` | low | ≥ 20 access-denied errors for one principal | Misconfigured application |

Failed operations do not count as changes: a refused `StopLogging` is not "logging disabled".

## Timeline and hunting

These events go on the case timeline, at most 500 per file:

| Kind | Events |
|---|---|
| `cloud.signin` | sign-ins |
| `cloud.privilege_change` | privilege changes |
| `cloud.logging_change` | audit-logging changes |
| `cloud.mail_forwarding` | mail-forwarding changes |
| `cloud.root_activity` | other AWS root activity |

Each event's data holds the provider, action, actor, address, outcome, MFA state, error, target and service.

The hunt library ships four hunts over these events:
- `cloud_logging_disabled` (T1562.008);
- `cloud_signin_no_mfa` (T1078.004);
- `mail_forwarding_rule` (T1114.003);
- `cloud_privilege_grant` (T1098).

A hunt over a case without the relevant events reports `no_data`, never "no matches". A CloudTrail-only case, for example, gives
`no_data` for the mail-forwarding hunt.

## Licensing

Cloud log forensics is the `cloud_logs` feature (professional, team, enterprise and trial plans; not individual). The check runs on the
server, inside the tool. On a plan without the feature, the planned task **fails** with "the … plan does not include cloud log forensics".
It is never shown as an empty result.

## What this does not do

- No live collection from AWS, Azure, Google or Okta APIs, and no credential storage for them.
- No GuardDuty, Defender or Security Command Center finding import, no CloudTrail Lake or data-event (S3 object) analysis beyond what the
  export contains, and no VPC flow logs.
- No geolocation or impossible-travel detection. That needs a location database whose licence must be reviewed first.
- No baselining. Thresholds are fixed and stated above.
- What a log does not contain cannot be seen. Filtered or sampled exports, and the time outside the export, are invisible. Every result
  carries this warning.
- Validated on synthetic exports written to each provider's documented field names, **not** on real tenant exports. Real-data validation is
  an open item in `LAUNCH_PROGRAM.md`.

## Engine budget

The planner adds one task per specialist per evidence item. With this agent, a plan needs 22 tasks per item, or 23 with Volatility
configured. The request cap was raised from 64 to 72 so that the promised 3 items per investigation fit in every configuration. Runner
concurrency limits are unchanged. The reasoning is in `docs/TEST_FAILURES.md`.

## Tests

- `tests/unit/test_cloudlogs.py` (11 tests):
  - recognition of every source;
  - other JSON is not recognised;
  - containers and counts;
  - normalisation;
  - time zones are never guessed;
  - request bodies are not copied;
  - values are bounded;
  - bad records are counted;
  - a fuzz test.
- `tests/integration/test_engine_cloud.py`, through API, runner and engine with signed reports:
  - CloudTrail ground truth (seven rules, admin-policy severity, timeline kinds);
  - Entra, Okta and M365 in one request;
  - GCP, Workspace and Azure;
  - a benign export with no findings;
  - library hunts over the recorded timeline, including `no_data`;
  - the licence refusal.
