# Advisor (phase A3)

`engine/advisor.py` — `GET /v1/engine/requests/{request_id}/advice` (permission `engine.read`, case access required).

It reads the recorded result of a **finished** request and returns four kinds of proposal. It uses fixed rules, no model, and has no network or process access (a test asserts the module imports none).

| Proposal | Source | Rule |
|---|---|---|
| `hunts` | `deploy/hunts` library | at least one required record type of the hunt exists in the investigation's records (same record model the hunting module uses) |
| `playbooks` | `deploy/playbooks` | the playbook's categories include a category derived from the findings by whole-word keyword rules; approval steps are listed |
| `collections` | `deploy/collectors` | the profile's platform matches the platform the recorded item types point to (win./linux./mac.); the profile's `requires_approval` is shown |
| `iocs` | the result's own indicators | a CSV for the case's own IOC import; values that cannot be normalised are listed as skipped; **no enrichment, nothing is sent** |

Every proposal carries `proposed_only: true`. The Advisor creates no hunt, incident, IOC set or collection job and runs no tool. Acting on a proposal uses the normal endpoints, with the examiner's own permission, and collection keeps its existing approval flow. The read is audited as `engine_advice_read` (counts only).

## Limits (do not overstate)
- Keyword matching is coarse: a proposal is a lead, not a conclusion. The examiner decides the incident category.
- Hunts see only what ARGUS recorded (see `hunting.COVERAGE_NOTES`).
- There is no live threat-intelligence feed. Offline IOC sets are imported by the examiner.
- The console combines Next steps with Verifier & Advisor. It also shows verification on Warnings & errors. Review roles can run as read-only tasks. Confirmed operations use the existing case and collection APIs.

Tests: `tests/unit/test_advisor.py` (8), `tests/api/test_api_director.py::test_advice_is_proposals_only_and_guarded`, `tests/security/test_authorization.py`.

## Executive review in the request graph

Opt in with `team_review: true` when previewing or submitting a Director request. The console enables this for automatic triage and offers a switch for custom plans. Six nodes count toward the ordinary task and runtime budgets.

1. The executive coordinator inspects completed dependencies and assigns hunting and endpoint review for recorded items, incident review for findings and offline intelligence for indicators.
2. Each assigned specialist can read only its own catalogue through a task-scoped grant. Recommendations use deterministic rules on the investigation's dependency results, before final correlation. The indicator agent checks normalization and produces a count, without reputation lookups.
3. The executive summary counts proposals by role. A skipped, inapplicable dependency is allowed only at the new read-only review joins with no input references and a successful input. A failed analysis blocks dependent reviews. Actual cancellations and timeouts are not treated as conditional skips.

Use **Agent activity** to rotate the graph, inspect individual assignments, state, grants and recorded output. The final **Verifier & Advisor** view recomputes proposals from the consolidated record, including correlations. Its suggestions may differ from the earlier reviews.

**Create hunt** creates a definition only. **Open incident and apply playbook** asks the examiner to classify the incident. Creation and application are separate requests. If application fails, the existing incident is linked for recovery. **Request collection** requires an enrolled compatible device, the current profile and a reason. A profile without additional approval may start immediately after submission. **Import IOC set** imports the displayed CSV for offline use. All actions require explicit confirmation under the current user's ordinary service permissions.
