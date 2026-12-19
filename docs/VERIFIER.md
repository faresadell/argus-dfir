# The Verifier (phase A2)

A deterministic gate in the report path. No model is consulted and nothing is changed. It re-checks, from the finished report alone, the promises the engine
makes about every finding, so a damaged, tampered or buggy record cannot reach an examiner or a client looking like a verified result. The engine already
refuses most of these when a task finishes (`results.validate_result`); this is a second, independent check at the point where findings are presented.

Code: `packages/core/argus_core/engine/verifier.py`, called from `engine/report.py`. Service: `engine_verify`, and the gate in `engine_report`. Tests:
`tests/unit/test_verifier.py`, `tests/api/test_api_director.py`, and the operations are listed in `tests/security/test_authorization.py`.

It is a check inside the report build, not a task agent that runs in the orchestrator.

## What blocks a report
| Check | A finding is refused when |
|---|---|
| basis | it cites no evidence, or cites evidence the report does not cover |
| hash | a hash it cites differs from the hash recorded for that evidence at ingest |
| run | it does not say which agent, task node and task id produced it |
| tool | no tool and version is recorded for the task (the engine's own provenance, not agent text) |
| rule | it names a rule with no catalogue entry that explains it |
| nature | it is a hypothesis, or came from an AI-assisted agent |
| rating | severity is not a known level, or confidence is not a number in [0, 1] |
| identity | its id is missing or repeated |

A citation without a locator is only a **warning**; it never blocks.

## What happens when it blocks
- `engine_report` (json, html, pdf and timesketch) refuses with "report blocked by the verifier", and writes `engine_report_blocked` to the audit chain with the
  failed check names. Nothing is rendered.
- `GET /v1/engine/requests/{id}/verification` returns the full record (every problem and warning) so the examiner can see what failed.
- A passing report carries `verification` (verdict, counts, warnings). It is inside the report hash. The field is additive; `report_version` stays 2.

## What it does not do
It does not judge whether a finding is *right*. That stays with the analyst's review. It does not look at hypotheses or observations, and it cannot repair a
record.

## Honest limits
- Real findings from a real run pass (checked on an auth-log investigation). The blocking cases are exercised by deliberately broken findings and by damaging the
  report builder's input. The stored result of a finished request cannot be edited (the database refuses), and that control was not weakened to test this.
- The check runs when a report is requested, not continuously.

## Correlation provenance

For new investigations the runner records the in-process correlation pass as a request-scoped step with ID
`<request_id>:correlate`. The recorded version identifies the correlation implementation. Increment it when its logic changes.
The report reads the stored run. No provenance is reconstructed for older results. If their correlation findings lack
support, the gate still blocks the report. Run a fresh investigation on the preserved evidence to obtain a new record.
