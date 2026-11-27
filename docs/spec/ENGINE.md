# Agent & Tool Engine (Phase 23)

Status: implemented and tested on SQLite; PostgreSQL SQL verified, driver path NOT run (see "Not verified"). NOT production-ready.

## What exists
| Part | Module | Notes |
|---|---|---|
| Schemas | `engine/schema.py` | JSON Schema 2020-12, no `$ref`, size/depth bounded, top-level `additionalProperties` must be stated; validation messages never contain values |
| Contracts | `engine/contracts.py` | task states + the only legal transitions, error vocabulary, `Scope`, `Grant`, `Task`, `ExecutionContext`, `CancelToken` |
| Agents | `engine/agents.py` | `AgentSpec` (id, name, version, description, per-capability input/output schema, timeout, attempts, permissions, `ai_assisted`, concurrency), `Agent.accepts/status/run`, `AgentRegistry` (deterministic selection: available, highest version, lowest id) |
| Tools | `engine/tools.py` | `ToolSpec` + `ToolRegistry.invoke`: policy -> input schema -> bounded execution -> output schema -> structured result; every step audited |
| Policy | `engine/policy.py` | deny by default (below) |
| Results | `engine/results.py` | unified `Result`; findings need evidence, hypotheses are separate, evidence must be in scope |
| Orchestrator | `engine/orchestrator.py` | `plan()` request -> task DAG; `consolidate()` |
| Runner | `engine/runtime.py` | `EngineRunner`: leased, bounded, cancellable, retrying, recovering |
| Built-ins | `engine/builtin.py` | the only tools/agents that exist |
| Storage | `repository_engine.py`, migration `0010_engine.sql`, SQLite mirror | no second database |
| Service/API | `service.py` (`engine_*`), `/v1/engine/*` | existing auth/RBAC/validation/rate conventions |

## Tools and agents that exist today
Tools: `evidence.describe`, `evidence.verify`, `analysis.exiftool`, `analysis.qpdf`, `analysis.sleuthkit` (adapter tools run the existing pipeline `_run_analysis_as`: verify -> private copy -> isolated run -> verify -> record). A tool whose binary is missing, or whose mode is unsupported, is registered but reported `unavailable` and cannot be invoked. Partition adapters and every adapter tool when `inprocess_analysis` is off (the API deployment) are unavailable: **worker-job execution of adapters from the engine is not implemented.**
Agents: `evidence.agent` (describe, verify integrity), `analysis.agent` (one capability per adapter: `file.metadata.extract`, `pdf.structure.inspect`, `disk.filesystem.inspect`).
Not implemented (architecture only allows them): memory, network, malware, threat-intel, timeline, web, code, reporting agents. No AI/LLM agent exists; `ai_assisted` is enforced (hypotheses only) for when one does.

## Task lifecycle
`queued -> validated -> assigned -> running -> completed | failed | cancelled | timed_out`; `queued/validated/assigned/running -> failed|cancelled`; `running|assigned|validated -> queued` for a retry or crash recovery. Every attempt passes validated and assigned again. Terminal states are final. Enforced three times: Python (`check_transition`), compare-and-set in the repository, and a DB trigger (SQLite + PostgreSQL). A test fails if the PG migration and `TASK_TRANSITIONS` drift.
Dependent of a failed/timed-out/cancelled dependency -> `failed (dependency_failed)`. A false `condition` -> `cancelled (condition_not_met)`, its dependents `cancelled (dependency_skipped)`; skips do not fail the request.

## Limits (all enforced, tested)
max 64 tasks/request; timeout <= 900 s (capability default applies); attempts <= 3 and <= the capability's own cap; retries only for errors marked retryable (`TransientError`), bounded backoff <= 2 s; `max_parallel` (<=16) running tasks per runner; per-agent `max_concurrency`; at most 8 executions may outlive their timeout (then no new task starts); request lease with renewal; `engine_run_pending` is bounded (<=100 requests) and exits.

## Permission model
A tool call is allowed only if ALL hold (first failure is recorded as the reason): tool registered and available; agent declares `tool.invoke:<tool>` (or `tool.invoke:*`); the task's grant lists the tool; the grant holds every permission the tool requires and so does the agent; evidence parameters are in the task scope; an intrusive tool additionally needs `authorize_intrusive` with a reason AND every target parameter inside the request's `targets` (exact host/origin or CIDR; no wildcards, no suffix match, no DNS). Empty targets = no intrusive call can pass. Grants are fixed at planning from the request, default empty, and a requester can delegate only permissions it holds (`Permission` values from its roles). No intrusive tool is registered today; the mechanism is tested with a test tool only.
New permissions: `engine.submit`, `engine.read` (examiner only; admin and norole denied; case membership enforced via the existing scoped `@requires`).
Requester re-check: before every attempt the runner re-verifies that the requester still exists, is enabled, holds `engine.submit`, is still a member of the case, and the evidence is still in the case; otherwise the task fails `access_denied`. Adapter tools run under actor `engine:user:<requester>`.

## Results
`Result` = status, summary, items (kind `finding|hypothesis|observation`, severity, confidence, `basis` evidence refs, `derived_from` result refs), indicators (must cite evidence), evidence refs, warnings, errors, provenance (filled by the engine: tool id, version, invocation id), output (validated against the capability's output schema), metadata. Rules enforced: a finding without `basis` is rejected; basis outside the task scope is rejected; an `ai_assisted` agent may not emit findings; hypotheses need a confidence. Later tasks consume earlier results only through explicit `input_refs`/`condition` pointers (`/output/value`), resolved at run time; an unresolvable reference fails the task. The request result groups findings, hypotheses, observations, indicators, evidence refs, warnings, errors; every item carries `source {node, task_id, agent}`.

## Audit
Each task has an append-only hash-chained event log (`engine_task_events`), and every event is mirrored in the same transaction into the global `audit_log` (`engine.<event>`). Events: task.created/validated/assigned/started/retry/recovered/rejected/completed/failed/cancelled/timed_out, tool.authorization (allow AND deny) / started / completed / failed / timed_out / cancelled, agent.* (agent-emitted, name-restricted, size-capped). Unexpected exceptions are stored by TYPE only, never message. Request create/claim/cancel-request/finish and rejected submissions are audited.

## API (all authenticated; unknown ids answer 403 like the rest of the API)
`GET /v1/engine/agents[?capability]`, `GET /v1/engine/tools[?capability]`, `GET /v1/engine/tools/{id}/status`, `POST /v1/cases/{case}/engine/requests` (202, recorded only), `GET /v1/cases/{case}/engine/requests`, `GET /v1/engine/requests/{id}` (tasks + consolidated result), `POST /v1/engine/requests/{id}/cancel` (202; flag, runner acts), `GET /v1/engine/tasks/{id}` (state, result, events, chain validity). The API process never executes a tool. Runner: `argus-core engine-run [--max-requests N]` (CLI) / `EvidenceService.engine_run_pending`.

## Persistence and recovery
`engine_requests` (lease, cancel flag), `engine_tasks` (mutable: state, attempt, agent, result, error, timestamps; definition immutable by trigger), `engine_task_events`. No deletes. A dead runner's lease expires; the next claim recovers tasks stuck in validated/assigned/running: back to `queued`, or `failed (runner_lost)` when the started attempt was the last allowed; completed tasks are never re-run.

## Not verified / known limits
- PostgreSQL: migration 0010 applied and its triggers exercised on a temporary PG16 server, grants files applied; the psycopg driver path of `EngineRepositoryMixin` was NOT run (no psycopg here). Worker-role grants for the engine runner are written but the runner has no split-role PG test.
- exiftool and sleuthkit adapter paths were not executed here (binaries absent); qpdf was executed for real.
- Cancellation of a running tool is cooperative; a tool that ignores it is abandoned after the task timeout (the daemon thread cannot be killed; the cap above bounds the damage). Adapter tools are isolated by the existing `run_isolated` (killed on timeout).
- No separate engine daemon/supervisor: the runner is started by an operator and exits.
- Multi-request fairness/priorities do not exist (oldest first).
- Mixed-version deployments: the API must be upgraded after migration 0010.
