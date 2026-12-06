# Incident response

ARGUS runs incident response on top of cases. An incident belongs to exactly one case and inherits that case's members, evidence, findings
and audit trail. Nothing in this module executes actions on customer systems: response actions are recorded decisions with two-person
approval. The endpoint module (docs/ENDPOINTS.md) collects files from enrolled endpoints but dispatches no actions: containment such as
host isolation is not built, and an approved action is still carried out by a person outside ARGUS and then verified here.

## Model

| Record | Storage | Notes |
|---|---|---|
| Incident | `incidents` (append-only) + `incident_events` | Its state (status, severity, priority, assignee, summary, playbooks, lessons) is derived from events. Nothing is updated in place. |
| Task | `incident_tasks` (append-only) + `incident_task_events` | Created by a playbook or by hand. Status, notes, links, approval, execution and verification are events. |

Every write also appends to the hash-chained audit log in the same transaction (`incident.created`, `incident.update`, `incident.playbook`,
`incident.task.*`, `incident.lesson`). PostgreSQL triggers refuse `UPDATE` and `DELETE` on all four tables (migration
`0013_incident_response.sql`).

Vocabulary:
- **Statuses**: new, triage, investigating, containing, eradicating, recovering, post_incident, closed.
- **Severity**: critical, high, medium, low.
- **Priority**: p1 to p4.
- **Phases**: triage, investigate, contain, eradicate, recover, post_incident.

## Playbooks

Playbooks are data: YAML files in `deploy/playbooks/`. Each is validated at load time, and its SHA-256 is recorded when it is applied, so
a report shows exactly which version guided the response. Shipped playbooks:

| Playbook | Steps |
|---|---|
| ransomware | 9 |
| account_compromise | 6 |
| malware | 6 |
| network_intrusion | 5 |
| endpoint_investigation | 4 |
| containment_recovery | 5 |
| threat_hunt | 5 |

Each playbook declares its prerequisites, evidence sources, success criteria, failure handling and report sections. Each step declares its
phase, kind, guidance and success condition.

Validation rules (enforced in `incidents.validate_playbook`, tested):
- A contain or recover step whose `action` changes a system (anything other than `recommend.*`) must set `requires_approval: true`.
- Only steps with a system action may require approval.
- Every playbook has a review step.

Customers can add their own playbooks to the directory. Invalid files are refused at load time and are not silently skipped.

## Two-person rule

For a task that requires approval:
1. A responder requests approval (`approval_requested`).
2. A **different** case member with `incident.approve` approves or rejects it. A rejection needs a reason, and it blocks the task.
3. Only after approval can someone record the execution (`executed`).
4. A **different** person from the executor verifies the result (`verified`).
5. Only a verified task can be marked done.

The API refuses each out-of-order step with 422 and names the rule that was broken. The console hides the buttons that the rules would
refuse, but the server is the authority.

## Closing

An incident can be closed only when every task is done or skipped and at least one lesson is recorded. A follow-up can be recorded as
well. An assignee must be a member of the case.

## Links

Task links (evidence, finding, engine request, hunt) are checked to be in the same case. A link to another case's record is refused, and an
unknown id is treated the same way as a foreign one.

## Report

`GET /v1/incidents/{id}/report` builds `argus-incident-report/1` from recorded data only:
- the incident, its playbooks and their hashes;
- every task with who requested, approved, executed and verified it;
- linked evidence with hashes;
- analyst and engine findings on that evidence;
- the timeline and the lessons learned.

`?format=html` returns a printable page, and `X-Report-SHA256` carries the hash of the exact bytes served. The report states plainly that
playbook steps are guidance and that execution records are statements by the named responders, not observations made by ARGUS.

## Permissions and licence

- `incident.read`, `incident.write` and `incident.approve` are granted to examiners.
- Admins have no access to incident content, the same separation of duties as for cases.
- All three need case membership.
- Writes need the `incident_response` licence feature, and an expired licence makes incidents read-only.

## Tests

- `tests/unit/test_incidents.py`: playbook validation, state derivation, the two-person rule and closing rules.
- `tests/api/test_api_incidents.py`: the full lifecycle over HTTP, membership isolation, links, report, timeline and audit.
- `tests/security/test_authorization.py`: the permission matrix.
- `tests/postgres/test_postgres_migrations.py`: append-only enforcement.
- The web e2e: open an incident, apply a playbook, and confirm the requester is not offered Approve.
