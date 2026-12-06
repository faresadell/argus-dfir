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
max 72 tasks/request; timeout <= 900 s (capability default applies); attempts <= 3 and <= the capability's own cap; retries only for errors marked retryable (`TransientError`), bounded backoff <= 2 s; `max_parallel` (<=16) running tasks per runner; per-agent `max_concurrency`; at most 8 executions may outlive their timeout (then no new task starts); request lease with renewal; `engine_run_pending` is bounded (<=100 requests) and exits.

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

Per evidence item: `verify` (integrity) -> `classify` (new capability `evidence.classify`/tool of the same name: type from the first 2 KiB, read-only, audited: `pdf | disk_image | unknown`; a signature, not an analysis) runs only if the integrity check **matched**; then, behind conditions on the classification output, `pdf.triage` (real qpdf) **or** `disk.partitions.list` (mmls) -> `graph.compute` -> `disk.partitions.discover` (takes the graph run id by reference) -> `disk.partition.entries.list` (fls) for partition slots 0..3, each slot only if the discovery output really contains that partition. `describe` is independent. Inapplicable branches are **skipped** by the engine (`condition_not_met` / `dependency_skipped`, never run, never counted as success; the CLI shows `skipped`). A tool/agent that does not exist or is unavailable when the request is planned is **left out and reported** in the response's `plan.unplanned` with the reason; one that disappears later fails its task honestly (dependents fail, the request is not reported complete). Unsupported evidence (`unknown`) therefore only gets integrity, metadata and classification. Limits: 3 items per request (up to 17 tasks each, 64 per request); partitions beyond slot 3 are visible in `partitions` output but not listed with fls.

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


## Timeline specialist (`timeline.agent`, capability `timeline.build`, tool `graph.timestamps`)
Builds timeline events from timestamp artifacts that the evidence graph **already holds** (normalised by the graph worker from real tool observations, e.g. qpdf `content_timestamp`). Tool `graph.timestamps` is read-only (permission `graph.read`, no evidence content access, max 200 rows, current/stale artifacts only). The agent never runs a tool of its own, never guesses a zone and creates **no findings**: a zone-less time becomes an *unplaced* event, an unusable one becomes an observation (no event), a stale artifact makes the event `uncertain`. Each event cites the evidence sha256 and carries artifact id, run id, tool, tool version and record ref as provenance. `event_id` excludes the kind label, so the same instant/field/evidence reported by `pdf.agent` and by the graph is one event. In the investigation plan it follows `pdf.triage -> graph.compute (pdfgraph) -> timeline.build`; it is left out and reported under `plan.unplanned` when the graph tools are unavailable. Limits: PDF `Info` dates only (what a real tool is installed for here); the source's own precision is not stored by the graph, so precision is derived from the normalised value.

## Evidence types, in-process specialists, correlation and reports (Phase 23 sprint)
**Classification** (`evidence.classify`, first 2 KiB, signature only, extension never consulted): `pdf`, `disk_image`, `pcap` (pcap/pcapng), `evtx`, `registry_hive`, `sqlite_db`, `archive` (zip/gzip/7z/tar — identified, NOT opened), `executable` (ELF, PE), `image` (JPEG/PNG), `filesystem_image` (ext2/3/4 superblock), `linux_auth_log` (>=2 syslog-style sshd/sudo/login lines in a text head), else `unknown`. Types without a specialist get integrity + metadata + classification only and the report lists them as not analysed.

**In-process specialists** (pure-Python bounded parsers over the service's analysis gate `_read_for_parse_as`: requester re-check, fresh integrity verification, audit, read-only `O_NOFOLLOW`, size limit; no file written, no process, no network):
| Agent / capability | Tool | Limits |
|---|---|---|
| `network.pcap.agent` / `network.pcap.summarize` | `pcap.summary` (<=32 MiB) | Ethernet/raw-IP, IPv4/6, TCP/UDP flows, DNS queries, capture time span; no TLS/HTTP decoding, no reassembly; undecoded packets are counted |
| `linux.authlog.agent` / `linux.auth.analyze` | `linux.auth_log` (<=8 MiB) | sshd failed/accepted/invalid, sudo, useradd; rules: `ssh_failed_burst` (>=5), `ssh_success_after_failures`, `user_created`; legacy `Mon DD` lines have no year/zone: counted, no timeline event |
Findings exist only from deterministic rules over matched lines and cite `lines a-b` of the evidence. Sudo command text is never copied into findings.

**Correlation** (`engine/correlate.py`, pure and deterministic, applied by `consolidate`): `shared_address_log_capture` (an address in a log finding and in a capture flow of OTHER evidence, with the time relation stated) and `account_created_after_login` (<=600 s, same log). Each correlation lists its rule, explanation, what it does NOT establish, and member item/event ids; a correlation finding carries the union of its members' evidence basis and is added only if every member has evidence.

**Report** (`engine/report.py`, `GET /v1/engine/requests/{id}/report?format=json|html|pdf`, service `engine_report`): sections executive summary, scope, evidence inventory + hashes, methodology, tools and versions, coverage, findings, timeline, correlations, limitations, unavailable capabilities, skipped, errors, analyst notes, conclusion, appendix. JSON is authoritative and carries its sha256; HTML/PDF render the same JSON; `generated_at` is the request finish time so a finished request always yields the same report. Review status is `unreviewed` (no review workflow exists for engine findings yet); analyst notes are empty (none can be recorded yet); an empty findings list is stated as "not evidence of a clean source".

**Tool environment**: `deploy/tools/manifest.json` (pins, sources, checksums where known, license status, host/container scope, integrated vs planned) and `scripts/check_tool_environment.py` (real probe; `--require ID` for CI). Planned tools stay `open` (licence unreviewed) and are never reported available.

## Static malware triage (Sprint 2: `malware.static.agent`, capability `malware.static.analyze`)
**Nothing is executed, loaded or mapped; nothing is emulated unless the deployment enables FLOSS emulation (`ARGUS_FLOSS_EMULATION=1`, interpreted by FLOSS, never native).** Evidence classified `executable` (ELF/PE by signature) gets one task `eN.malware`; other types skip it.
| Tool | How it runs | What it reports |
|---|---|---|
| `executable.static` | in-process, `engine/parsers/executable.py`, bounded read <=32 MiB through the analysis gate | sha256 (the verified evidence hash), md5/sha1 (only if the whole file was read), entropy, ELF: class/type/machine/segments/sections/needed/imports/exports/interpreter/rpath/stripped/W+X segments; PE: type/machine/subsystem/sections (+entropy, flags)/imports/exports/overlay/header timestamp |
| `yara.scan` | the real `yara` binary (pinned 4.5.8) via `engine/sandboxed.run_bounded` over a private 0700 temp copy of the bytes (deleted afterwards); fixed rule file `deploy/yara/argus_baseline.yar`, callers cannot pass rules or arguments | rule matches with the rule's own severity/confidence/limitation metadata; the isolation that was really in force (no shell, scrubbed env, rlimits, timeout, network namespace when `unshare --net` works) is recorded in the result |
| `capa.analyze` | operator-installed capa 10.0.0 (own virtualenv, `scripts/install_flare_tools.sh`) via `run_bounded` over a private 0700 copy; fixed rule set and FLIRT signatures from `ARGUS_CAPA_RULES` / `ARGUS_CAPA_SIGS` (tree hashes recorded); static disassembly, no execution or emulation | capabilities with namespace, ATT&CK and MBC ids, match count and addresses (library rules dropped); findings only for the namespace table in `malware.py` (`_CAPA_NOTABLE`), the rest are observations |
| `floss.strings` | operator-installed FLOSS 3.2.0 via `run_bounded`; `--only static` unless `ARGUS_FLOSS_EMULATION=1` (vivisect emulation: interpreted, never native) | string counts per type, recovered stack/tight/decoded strings (bounded), literal IPv4/URL/host indicators (nothing resolved); `mode` recorded |

**Deleted-file metadata (TSK, REAL).** From the real `fls` listing, `disk.partition.entries.list` now also emits `deleted_entries_present` (low severity, only when unallocated file names exist), `deleted_entry` observations and `fs.deleted_inode_change` timeline events (from ctime). This is metadata only: content recovery (icat) is NOT implemented, and the result carries a warning saying so. Validated with a real mke2fs/debugfs image whose ground truth is 2 deleted files.

`run_bounded` is NOT the worker sandbox: it adds what a plain subprocess can (listed above) and reports what applied. Findings are deterministic rules and always hedged: high-entropy code section (0.6), PE writable+executable section (0.55), injection-API import set (0.6), ELF W+X segment (0.5), YARA matches (the rule's own confidence). The PE `TimeDateStamp` becomes a timeline event with a warning that it is builder-controlled. An unavailable `yara` makes the task `partial` and says so; `yara.scan` is granted to the task only while its probe succeeds.
**Validation** (labels): ELF parser vs `readelf` on a real gcc binary (REAL); PE parser vs `pefile` on 220 corkami corpus files: 191 identical on section names, entry, base, timestamp, imports and exports; 29 differ or are rejected, all handcrafted malformed/edge-case files (bad signatures, truncated or looping tables) where this parser rejects or reads fewer fields than pefile's heuristics (differences listed in the commit message, not hidden). The corpus licence is unverified, so it is a local test oracle only and tests skip without it. PE structures are also hand-built in tests with known fields (FIXTURE). 300 mutated PEs plus hostile headers must only ever raise `ValueError`.
**Not done**: unpacking, import-hash/reputation lookups (disassembly-based capability identification: capa, see above), .NET metadata, resources, certificates (the presence of a security directory is reported, the signature is NOT verified), Mach-O, third-party rule sets.

## Forensic tool environment (Sprint 2)
Built from source and pinned (`scripts/build_forensic_tools.sh`, `deploy/tools/manifest.json`): Sleuth Kit 4.14.0 (release tarball sha256-pinned; `mmls`, `fls` used by the existing worker adapters) and YARA 4.5.8 (git commit pinned). Licences: TSK fstools/vstools IPL/CPL (GPL parts not built), YARA BSD-3-Clause; see `docs/LICENSE_MATRIX.md`. Since 2026-12-04 the same script also builds qpdf 11.9.0 (release tarball sha256-pinned) and ExifTool 13.59 (commit pinned, script digest checked against the lock). The CI job `forensic-tools` runs the real-tool tests against those builds.
**Not available** (explicit, not placeholders): TShark (heavy dependency tree not built here), Volatility 3 (needs symbol tables and a validated memory image; none available), EVTX/registry/Prefetch/LNK/Amcache/SRUM parsers. python-evtx (Apache-2.0, pure Python) was evaluated at commit 4d8ba92d and not integrated: its sample logs have unclear redistribution terms, no independent second parser exists here to validate normalized output, and pip is blocked so it would have to be vendored. A parser is added only when it can be checked against an independent reference.

## Windows artifacts, network and memory (Sprint 2, batch 2)
All of the following run through the same planner/runtime/authorization/audit/report path; one task per evidence item (`eN.windows`, `eN.tshark`, `eN.memory`) keeps a 3-item request at 63 tasks (limit 64). Classification adds `windows_lnk`, `windows_prefetch`, `memory_image` (LiME / Windows crash-dump headers) next to `evtx` and `registry_hive`; the classifier also emits a `family` (`windows_artifact`) that the planner conditions on.
| Capability | Implementation | Validation status |
|---|---|---|
| `windows.artifacts.analyze` (EVTX, registry hive, LNK, Prefetch v17/23/26) | ARGUS-authored bounded parsers `engine/parsers/{evtx,regf,lnk,prefetch}.py` from the public layouts (no third-party code) | **FIXTURE only.** `tests/fixtures/winfix.py` builds artifacts independently of the parsers with ground truth chosen in the test; every parser is fuzzed (only `ValueError` allowed). **Not compared with any real Windows file or reference tool**: real-world variants (e.g. EVTX produced by other Windows builds, hives with big-data values, v30 prefetch) may fail and are reported, not guessed. |
| EVTX rules | failed-logon burst (4625 >= 5 per address), logon after failures (4624), log cleared (1102/104), service install (7045/4697, user-writable path flag), account created (4720) | hedged, evidence-linked; event message text is not rendered |
| Registry rules | Run/RunOnce autoruns, Amcache `InventoryApplicationFile` (path, SHA-1 FileId, size), ShimCache/AppCompatCache of every control set (Windows 7 x86/x64, 8.0/8.1, 10/11 layouts, big-data values read; `shimcache_user_writable`; `win.shimcache_entry` timeline events carry the FILE's cached modification time, never a run time; presence is not execution) | transaction logs are not applied (dirty hives are flagged); Amcache never claimed as proof of execution |
| LNK / Prefetch | target times/size/volume/machine id/arguments; executable, run count, last runs, volumes, referenced files | Windows 10 MAM-compressed Prefetch is refused with a precise error |
| Correlations | `amcache_hash_matches_executable` (SHA-1 of an analysed executable equals an Amcache FileId in another item), `service_installed_after_logon`, `shared_address_log_capture` now also fed by Windows 4625/4624 findings | tested end to end on fixtures, incl. a negative control |
| Richer PCAP (pure Python) | single-packet HTTP requests (query string dropped, Authorization/Cookie never read), TLS ClientHello SNI, SYN port-scan rule | synthetic ground truth; no TCP reassembly |
| `network.pcap.dissect` (TShark) | adapter in `engine/netanalysis.py`, fixed argv, `run_bounded`, field-output normaliser | **tshark is not installed here: UNAVAILABLE, never planned, never executed.** Normaliser tested on hand-written text only. |
| `memory.analyze` (Volatility 3) | `engine/memanalysis.py`, operator-installed (`ARGUS_VOL3_DIR`), single fixed plugin `banners.Banners`, 64 MiB read cap | **REAL execution** of vol.py 2.28.3 on a synthetic LiME image with a planted banner (ground truth: text and offset) plus a negative control. All symbol-dependent plugins are NOT run (no offline symbols); raw dumps without a recognised header are not classified as memory images. |
`run_bounded` gained `env_extra` and a capped `fsize_mb` (default 0) so Volatility can write its private cache; both are reported in the recorded isolation.

## Document metadata (Sprint 3, batch 1)

`document.metadata` (in-process, <=64 MiB through the analysis gate) + `DocumentAgent` (`document.metadata.analyze`). One planner task per evidence item (`{p}.docmeta`, condition `family == document`; family covers `pdf`, `office_document`, `image`). The classifier now recognises an OOXML package by its first zip entry `[Content_Types].xml` (`office_document`); other zips stay `archive`.

`cloud.audit_log` (in-process, <=64 MiB through the analysis gate, server-side `cloud_logs` entitlement check) + `CloudLogAgent` (`cloud.audit.analyze`). One planner task per evidence item (`{p}.cloud`, condition `family == cloud_log`; evidence type `cloud_audit_log`). Exported CloudTrail, GCP audit, Google Workspace, Okta, Entra sign-in/audit, Azure Activity and M365 UAL logs; offline only. See `docs/CLOUD_FORENSICS.md`.
- PDF: header version, literal Info strings, dates, `%%EOF` count, counts of risky names (`/JavaScript /JS /OpenAction /AA /Launch /EmbeddedFile /URI /AcroForm /Encrypt /ObjStm ...`), URIs without query/fragment. Compressed object streams are NOT decompressed; the result warns when `/ObjStm` is present.
- OOXML: core/app properties, macro project, macro-enabled content type, external relationships (attachedTemplate, oleObject, ...) with query strings removed, embeddings, ActiveX. Nothing is fetched or executed; zip entry count and per-part decompressed size are capped.
- JPEG: EXIF make/model/software/times and GPS. Zone-less EXIF times are recorded as observations, never placed on the timeline.
- Rules: `pdf_active_content`, `pdf_embedded_file`, `pdf_multiple_eof`, `ooxml_macro_project`, `ooxml_external_reference`, `ooxml_embedded_objects`, `image_gps_present`, `doc_time_inconsistent`. Metadata times are the file's own claims.
- Validation: FIXTURE only (`tests/fixtures/docfix.py`; no exiftool/qpdf comparison). The hostile-input fuzz found and fixed a real defect (zlib errors escaping from corrupt zip parts).

`email.messages` (in-process, <=64 MiB through the analysis gate) + `EmailAgent` (`email.analyze`). One planner task per evidence item (`{p}.email`, condition `family == email`; evidence types `email_message`, `email_mbox`). Headers, the topmost Authentication-Results, links without query strings and attachments hashed in memory; nothing is written, opened, fetched or run. `network.logs` (in-process, <=64 MiB) + `NetworkLogAgent` (`network.logs.analyze`). One planner task per evidence item (`{p}.netlog`, condition `family == network_log`; evidence type `network_log`): Zeek dns/http/conn, BIND query, Squid, netfilter, Cisco ASA, FortiGate and OpenVPN. Rules, thresholds and limits: `docs/EMAIL_NETWORK_LOGS.md`. With both, a plan has up to 25 tasks per item; `MAX_TASKS_PER_REQUEST` is 78 so 3 items still fit (`docs/TEST_FAILURES.md`).

## Linux text artifacts (Sprint 3, batch 2)

`linux.artifacts` (in-process, <=8 MiB) + `LinuxArtifactsAgent` (`linux.artifacts.analyze`) replace the former auth-log-only task: ONE task per item (`{p}.authlog`, condition `family == linux_artifact`) covering `linux_auth_log` (delegated unchanged to the auth-log agent), `linux_passwd`, `linux_crontab` and `linux_shell_history`. Classification is by CONTENT (several consistent lines needed; a single line proves nothing).
- Rules: `passwd_extra_uid0`, `passwd_inline_hash`, `passwd_odd_home`, `passwd_system_shell`; `cron_suspicious_command`; `history_{download_and_execute,encoded_payload,reverse_shell,anti_forensics,privilege_or_account_change,defense_evasion,persistence_edit}`. Command text is pattern-matched, never run; history can be edited and does not prove execution.
- Secrets: password hashes are never returned; command text passes through `redact()` (passwords, tokens, Authorization headers, URL credentials AND URL query strings) and is truncated. An E2E asserts none of the fixture secrets reach the report (this caught a real leak of `?key=` query values, now fixed).
- History times appear on the timeline only when the shell recorded them (`#epoch` / zsh extended). Validation: FIXTURE only.
- Planner budget: `plan_investigation` refuses explicitly when the tasks exceed `MAX_TASKS_PER_REQUEST` (72) instead of truncating.

## Deleted-file content triage (Sprint 3, batch 3)

`disk.recover_deleted` (REAL `fls -r -d -p` + `icat -r`, via `run_bounded` over a private 0700 copy of the verified bytes) is an optional companion of the `filesystem.ext_superblock` task (`EXTRA_TOOLS`; granted only while TSK is usable, so no extra planner task). For a filesystem image (bare, or a partition of a disk image via `-o <start sector>`) it reads up to 25 deleted regular files (<= 8 MiB each) in memory and keeps only sha256, size, detected type and an all-zero flag. Rules: `deleted_executable_content` (medium), `deleted_type_mismatch` (low).
- Reallocated inodes are skipped (icat would return another file's data). For a partitioned disk image the tool is an optional companion of each `{p}.fls{k}` task (granted only while TSK is usable) and runs at that partition's start sector taken from the graph's partition artifact.
- NOT implemented: carving, journal replay, NTFS/FAT-specific handling beyond what `fls`/`icat` do on the same image.
- Validation: REAL TSK + mke2fs/debugfs ground truth (the recovered sha256 equals the bytes the test wrote); parser units use FIXTURE text.

## Correlation rules added (Sprint 3, batch 4)

`deleted_file_matches_executable` (recovered deleted-file SHA-256 == executable evidence SHA-256, confidence 0.95), `download_then_deleted_name` (browser download name == deleted entry name; deliberately weak, 0.55), `dns_query_matches_browser_visit` (capture DNS qname == browser-history host, 0.7), and `shared_address_log_capture` now also takes IPv4 addresses named in flagged shell-history/cron commands. All require DIFFERENT evidence items and state what they do not establish. Validation: pure-function FIXTURE tests plus a REAL-TSK E2E (bare ext image + PE + Chromium-style history).

## Network heuristics (Sprint 3, batch 5)

`pcap_beaconing` (>= 6 TCP flows to one dst:port with start-time CV <= 0.10 and mean spacing >= 1 s; medium, confidence 0.55) and `dns_long_labels` (>= 10 distinct queries with >= 20-char first labels under one parent, or a single name with a >= 50-char label / >= 100 chars; confidence 0.5) in `parsers/netheur.py`. Both are heuristics and say so: regular polling and CDN/security-product names are common. FIXTURE validation (synthetic flows and a synthetic pcap through the real engine); no real capture was used.

Not implemented and why: Windows 10 (v30) Prefetch and its MAM (Xpress-Huffman) compression: no reference decoder or real sample is available in this environment, so a decoder could only be checked against itself; the parser keeps rejecting these files with an explicit reason instead of guessing offsets.

Update (batch 6): partitioned-disk deleted-content triage is implemented as described above and validated with REAL TSK on an MBR disk image whose ground truth (the written bytes' sha256) matched.

## Preserving recovered content as derived evidence (Sprint 3, batch 7)

Opt-in per request: `POST /v1/cases/{case}/engine/investigations` with `"preserve_recovered_files": true`. The planner then grants `disk.preserve_deleted` (instead of `disk.recover_deleted`) and the delegated permission `evidence.ingest` ONLY to the tasks that can recover content; the requester must hold that permission or the request is refused at planning.
- Each recovered file (<= 8 MiB, at most 10 per task, not empty, not all zero, not truncated) is ingested as a NEW evidence item of the SAME case through the normal ingest path (`EvidenceService._ingest_as`: streamed hash, immutable object, read-back check, custody event, audit). Actor on the records: `engine:user:<requester>`; the requester's `evidence.ingest` right and case membership are re-read at run time (`_actor_may`).
- Provenance in `acquisition`: `derived`, `derived_from` (parent evidence id), `parent_sha256`, method (TSK version), inode, path, partition start sector, `derivation_key`. A second audit event `derived_evidence_ingested` names the parent. The parent is never modified.
- Idempotent per (parent, content sha256, derivation key); the check-and-ingest is atomic within a process (`_DERIVED_LOCK`). NOT covered: two separate engine processes ingesting the same file at the same instant (a database uniqueness constraint would be needed).
- A preserved file is ordinary evidence: it can be investigated in a later request (classification, executable triage, YARA...). Chaining inside one request is not done.
- Without the flag nothing is ingested (tested). Validation: REAL TSK on an MBR+ext4 image (preserved sha256 == bytes written, custody chain verifies, provenance fields, idempotence, re-investigation classifies the PE) plus service-level tests of authorization, cross-case refusal and idempotence.

## Sigma over EVTX (`windows.sigma`, Phase 25b)
`engine/sigma.py` is an in-process evaluator of the public Sigma specification over events decoded by `parsers/evtx.py`. The supported
subset is listed in the module docstring; anything else is refused per rule, with its reason, and counted in the result.

- **Rules:** `deploy/sigma/argus`, ARGUS-authored, plus the optional `ARGUS_SIGMA_RULES` directory. Compiled rules are cached per
  source tree hash.
- **Planning:** the planner grants the tool to the `eN.windows` task while it is available.
- **Agent:** `winagents._sigma` turns each matching rule into one finding.
  - Severity comes from the rule's level (critical becomes high) and confidence from its status: stable 0.7, test 0.6, experimental 0.5.
  - The basis is the matched EVTX records (at most 50 per rule), and the rule source is named.
  - Informational rules become observations.
  - The first match of each rule becomes a `sigma.match` timeline event.

