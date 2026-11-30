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
Tools: `evidence.describe`, `evidence.verify`, `analysis.exiftool`, `analysis.qpdf`, `analysis.sleuthkit` (+ partition adapters, which need `partition_artifact_id`).
**Execution path of `analysis.*` is chosen by deployment (`engine_adapter_mode`):**
- `worker` (API deployments, `inprocess_analysis` off): the tool submits a REAL job to the existing durable queue **as the requesting user**, so the worker re-verifies that user (exists, enabled, role, case access) at its own boundary; before submitting, the engine checks `analysis.run` + case access itself. Retry/recovery adopts the job recorded in the task's `tool.job_submitted` event instead of submitting a second one; the queue's one-active-job-per-(evidence,tool,partition) rule is the second guard. The tool polls with bounded backoff (0.1-1 s) until the job is terminal, the task deadline, or cancellation. On cancel/timeout it cancels **only a job it created** (never one it attached to), and the runner waits a bounded grace for that cleanup before settling the task (no orphan jobs). Success requires job `succeeded` with a recorded run; failed/cancelled/queue-full never become success (`worker_job_failed`, `worker_job_cancelled`, `queue_full` retryable).
- `inprocess` (CLI/dev): the existing pipeline `_run_analysis_as`. Partition adapters are worker-only.
- `disabled`: every adapter tool is `disabled_by_policy`.
Tool/API status values: `available`, `unavailable`, `missing_dependency` (binary absent per worker report / probe), `worker_unavailable` (no fresh worker report), `disabled_by_policy` (+ `degraded`). Only `available`/`degraded` tools are dispatched; a task naming any other status is rejected with the status in its message and no job is created.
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

## PDF triage specialist
`pdf.agent` / `pdf.triage` runs `analysis.qpdf` (through the worker) and derives only what qpdf reports: PDF version, whether the trailer declares `/Encrypt` (an evidence-supported finding, info severity), Info metadata, and qpdf warning count (an observation plus a low-confidence hypothesis about damage). It states in every result that page content, embedded files, scripts and actions were NOT examined. Each item names its source observation key and run id.

## Persistent runner
`engine-serve` claims requests while fewer than `--max-requests` are in flight (each request has its own runner, `max_parallel` tasks each), sleeps `--idle-poll` when idle, and on SIGTERM/SIGINT stops claiming, drains for `--drain` s, then interrupts what remains: tasks go back to `queued` with the interrupted attempt refunded (`task.interrupted`), the lease is released so the next runner claims at once, and worker jobs are NOT cancelled (the next runner adopts them from `tool.job_submitted`). Claim order is fair across cases (fewest leased requests first, then oldest); one case may hold at most 25 pending requests (503 `queue_full`), the whole queue 200. Expired leases of dead runners are re-claimed and their stuck tasks recovered.

## Partition analysis
Capabilities of `analysis.agent`: `disk.partitions.list` (mmls job), `disk.partitions.discover` (tool `graph.partitions`: current, valid `disk_partition` artifacts of the evidence graph, read-only), `disk.partition.entries.list` (fls job; needs `partition_artifact_id`, validated against case/evidence/graph freshness at submission and again by the worker against the actual bytes). Chain them with `depends_on` + `input_refs` (`/output/partitions/N/artifact_id`). No partition artifact => discover returns `partial` with a warning and a dependent task fails; nothing is invented. The graph step is an engine task too: `graph.agent` / `graph.compute` (tool `graph.compute`, permission `graph.request`) records a request with the EXISTING graph pipeline as the requesting user and waits (bounded polling) for the graph worker's recorded run; it contains no correlation logic. Retry/recovery adopts the request noted in the task's `tool.graph_requested` event; an identical pending request is shared. Graph requests cannot be cancelled once queued, so cancel/timeout stop the wait, record `tool.graph_wait_abandoned`, and leave the request to the worker. `disk.partitions.discover` accepts the graph task's `run_id` as `graph_run_id` (validated: a successful run of the same case). The full DAG is `mmls -> graph -> discover -> fls` with `depends_on` + `input_refs`. Availability needs a fresh worker report (`worker_unavailable` otherwise; `unavailable` in in-process deployments).

## Single-request investigation

`POST /v1/cases/{case}/engine/investigations {"evidence_ids":[...1..5]}` (CLI: `argus-engine investigate --case C --evidence E [--evidence E2]`; service: `submit_investigation`) plans ONE request from the registry and submits it through the normal path (same validation, scope, grants, per-attempt requester re-check). Planner: `engine/investigate.py` (pure; names no agent class; capability-driven).

Per evidence item: `verify` (integrity) -> `classify` (new capability `evidence.classify`/tool of the same name: type from the first 2 KiB, read-only, audited: `pdf | disk_image | unknown`; a signature, not an analysis) runs only if the integrity check **matched**; then, behind conditions on the classification output, `pdf.triage` (real qpdf) **or** `disk.partitions.list` (mmls) -> `graph.compute` -> `disk.partitions.discover` (takes the graph run id by reference) -> `disk.partition.entries.list` (fls) for partition slots 0..3, each slot only if the discovery output really contains that partition. `describe` is independent. Inapplicable branches are **skipped** by the engine (`condition_not_met` / `dependency_skipped`, never run, never counted as success; the CLI shows `skipped`). A tool/agent that does not exist or is unavailable when the request is planned is **left out and reported** in the response's `plan.unplanned` with the reason; one that disappears later fails its task honestly (dependents fail, the request is not reported complete). Unsupported evidence (`unknown`) therefore only gets integrity, metadata and classification. Limits: 5 items per request (11 tasks each, 64 per request); partitions beyond slot 3 are visible in `partitions` output but not listed with fls.

Engine fix made for this: a task's **condition is now evaluated before its input references are resolved**, so a skipped task never fails on references that cannot resolve.

## Findings, observations and the timeline

- **Items** (`findings` / `hypotheses` / `observations`) carry a deterministic `item_id` (content hash of kind, title, detail, severity, confidence, data and evidence basis). A finding requires evidence (`basis`), may cite the observations of the same result it rests on (`supported_by`, validated), and gets a warning when a basis reference lacks the recorded sha256 (its integrity reference). `ai_assisted` agents can only emit hypotheses (unchanged).
- **Timeline events** (`engine/timeline.py`, `Result.timeline_event`): `source_timestamp` (verbatim), `normalized_utc`, `precision` (year..microsecond, never inflated), `timezone_basis` (`utc` | `offset` | `unknown` | `assumed:<tz>`), `uncertain`, `basis` (evidence refs, mandatory), `source_field`. **No timestamp in the artifact, no event.** A timestamp without an offset is *unplaced* (`normalized_utc` null) unless the caller explicitly assumes UTC, which is recorded and flagged `uncertain`. Parsers: ISO-8601, PDF dates (`D:...`), epoch seconds; invalid values raise instead of being guessed. `pdf.agent` emits `pdf.created` / `pdf.modified` from the Info dictionary of a real qpdf run (an invalid date becomes an observation of the raw value).
- **Aggregation** (`consolidate`): duplicates (same `item_id` / `event_id`) from several tasks merge into one item with `also_from`; a finding and a hypothesis are never merged; the timeline is ordered by `(normalized_utc, kind, event_id)`, unplaced events are listed apart in `timeline_unplaced`; skipped tasks are listed in `skipped`, not in `errors`. Output is independent of task order.

## Running as a service (systemd)

`deploy/systemd/argus-engine-runner.service` + `scripts/install_engine_runner.sh install|uninstall [--prefix P] [--enable] [--purge]` run `python -m argus_runner serve` (`services/runner`) as the **non-root** user `argus-engine`. The installer never creates, prints or removes a secret, never starts the service unless `--enable`, and never touches `/var/lib/argus` or `/etc/argus/secrets`.

- **Identity**: the runner logs in as a dedicated ARGUS account (`ARGUS_RUNNER_USERNAME`, examiner role, member of NO case; password only from the credential file `ARGUS_RUNNER_PASSWORD_FILE`, mode 0400/0600). It needs `engine.submit` (the existing gate) and executes every request as its *requester*, re-verified per attempt. If the account is disabled, its session revoked or its role changed, the runner drains, releases unfinished requests and exits 4; it re-logs-in itself before the session expires. A dedicated least-privilege role (instead of examiner) is not implemented.
- **Validation**: `argus_runner check` (also the unit's `ExecStartPre`) validates configuration, database reachability, the service login and permission, and reports engine tool availability, without claiming anything. All configuration problems are listed together; exit 2 (do not restart).
- **Shutdown/restart**: SIGTERM = graceful (see above; `ARGUS_RUNNER_DRAIN_S` <= 60, `TimeoutStopSec=100`). `Restart=on-failure`; exit codes 2 (config), 4 (identity), 5 (not permitted) and 75 (another runner holds the state directory) are in `RestartPreventExitStatus`. After SIGKILL the lease expires (`ARGUS_RUNNER_LEASE_S`, default 60) and the next runner recovers the request, adopting worker jobs; tasks that finished are not re-run.
- **Health**: `Type=notify` (READY after the first successful claim cycle), `WatchdogSec=60` (a stuck loop is killed), and `argus_runner status` (`RUNTIME_DIRECTORY=/run/argus-engine`): 0 healthy, 3 degraded (alive but cannot claim, e.g. database down; retried with bounded backoff), 2 starting/draining, 1 not running or stale (dead pid or heartbeat older than 30 s).
- **Instances**: the lease model makes several runners safe (each request is claimed by exactly one; tested). A `flock` on the state directory only prevents an *accidental* second runner on the same host/state dir; additional deliberate runners need their own `ARGUS_RUNNER_STATE_DIR`.
- **Logs**: one JSON object per line on stderr (journald priority prefixes when attached to the journal); never a password, token or database URL.
- **Tested**: static unit checks, real `systemd-analyze verify/security --offline`, the installer into a staging root, and the runner as a real OS process (SIGTERM, SIGKILL + restart, stale lease, disabled identity, double start, two concurrent runners). **Not run**: an actual systemd manager (none on the build host), PostgreSQL through the runner process (psycopg unavailable), and the unit under a non-root account with the real `ProtectSystem=strict` sandbox.

## CLI: `engine-submit` / `engine-status`

Install: `pip install ./packages/client` (no third-party dependencies; console scripts `argus-engine submit|status|investigate`, `argus-engine-submit`, `argus-engine-status`). `argus-core engine-submit|engine-status` hands over to the same package and says so when it is not installed. Thin clients of the authenticated HTTP API (the standalone, standard-library-only package `packages/client`, kept outside `argus_core` whose invariant is no network stack) (`POST /v1/cases/{case}/engine/requests`, `GET /v1/engine/requests/{id}`, `GET /v1/engine/tasks/{id}`); they never open the database. Authentication reuses the `login` session (`ARGUS_SESSION_TOKEN` or the private session file). The API base comes from `--api-url` / `ARGUS_API_URL`; cleartext `http` to a non-loopback host is refused unless `ARGUS_ALLOW_HTTP=1`. The token is never printed.

```
argus engine-submit --case CASE --capability evidence.describe --evidence EV --tool evidence.describe --permission case.read
argus engine-submit --case CASE --request graph.json        # full task graph (JSON: {"tasks":[...]}); "-" reads stdin
argus engine-status --request REQ_ID [--wait 60] [--events] [--result]
```

`engine-submit` prints "queued" only when the server answered HTTP 202 with a request id; it prints that id and the server's status. `engine-status` shows per-task state, agent, attempt, tool/error details, request-level errors, optionally task event names (`--events`) and the final structured result (`--result`); `--wait` polls with a bounded timeout.

Exit codes: 0 ok, 2 invalid input / server validation, 3 not found, 4 not authenticated, 5 not authorized (the API answers 403 for unknown ids, so "unknown" and "forbidden" are not distinguished), 7 queue saturated / API unavailable (nothing was queued), 8 API unreachable, 1 unexpected. Tests: `tests/api/test_engine_cli.py` (real API server, real sessions, real EngineRunner; no mocks).

## Not verified / known limits
- PostgreSQL: migration 0010 applied and its triggers exercised on a temporary PG16 server, grants files applied; the psycopg driver path of `EngineRepositoryMixin` was NOT run (no psycopg here). Engine-table privileges for API submitter / worker runner / read-only observer are tested on a real PG16 with `psql` + `SET ROLE` (tests/integration/test_postgres_engine_roles.py); the psycopg LOGIN-role path is not run here.
- exiftool and sleuthkit adapter paths were not executed here (binaries absent); qpdf was executed for real, including through the worker queue (tests/integration/test_engine_worker.py; the worker backend there is the unsafe-local process runner unless runc is usable - not a sandbox).
- Cancellation of a running tool is cooperative; a tool that ignores it is abandoned after the task timeout (the daemon thread cannot be killed; the cap above bounds the damage). Adapter tools are isolated by the existing `run_isolated` (killed on timeout).
- The persistent runner (`argus engine-serve`, `EngineRunner.serve`) is a foreground process: there is no supervisor/unit file shipped, and a hard kill relies on lease expiry (not graceful release).
- Multi-request fairness/priorities do not exist (oldest first).
- Mixed-version deployments: the API must be upgraded after migration 0010.
