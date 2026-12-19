# The Director (rule-based, phase A1)

The Director turns an examiner's goal into one budgeted request for the investigation engine. **No model is consulted.** It only chooses among tasks
the engine already defines, and every task goes through the normal submission path: same validation, scope, grants, two-person rules and audit.

Code: `packages/core/argus_core/engine/director.py`. Service: `submit_director`, `director_goals`, `director_progress`. Tests: `tests/unit/test_director.py`,
`tests/api/test_api_director.py`.

## What it does
1. **Goal.** A goal id (`GET /v1/engine/director/goals`), or a sentence of at most 300 characters that fixed keyword rules map to one goal. The most keyword
   hits win; ties go to the first goal in the table; no match means full triage, and the answer says "no keyword matched". Whole words only. Arabic examples include افحص الشبكة for network review, راجع البريد for phishing, and افحص الذاكرة for memory review. Dialect, diacritics and spelling can affect matches. Check the planned goal before submission.
2. **Plan.** It takes the full evidence-aware plan from `investigate.py` (so a capability with no usable agent or tool is still reported as unplanned) and keeps the
   capabilities the goal needs. Integrity, description and classification always stay. Any task that depended on a removed one is removed too.
3. **Budget.** `max_tasks` (default 40, at most 78), `max_task_timeout_s`, `max_attempts`, `max_total_runtime_s` (worst-case serial time). A plan that does not
   fit is **refused with the numbers**, never truncated. Per-task caps are enforced by the engine at run time.
4. **Audit.** `engine_director_planned` records the goal, who chose it (examiner or keyword rule), the task count, the budget and what was left out. The
   examiner's sentence is **not** stored, only its length.
5. **Progress.** `GET /v1/engine/requests/{id}/progress`: counts per state, percent, failed tasks, and branches skipped because they did not apply (these are not
   failures and do not hold the request open).

## What it cannot do
Run a tool, approve anything, change a policy, or turn a hypothesis into a finding. It has no permission of its own beyond the caller's `engine.submit`.

## Goals today
Full triage, Windows triage, Linux and macOS triage, malware triage (static only), network review, disk overview, cloud and identity logs, email and phishing,
document review, memory review (needs an operator-installed Volatility 3), browser history.

## Console workflow

On Evidence, select **Start full triage after upload** before ingesting a file. Keep the page open until the investigation opens.
The server checks both ingest and submission access before accepting this upload. It acquires the evidence, then requests full triage with the executive review graph and a 78-task limit inside the same HTTP call. A runner must be available for execution. Submission is a separate database operation. If the process stops after intake or the response is lost, check Evidence and Investigations before retrying. A planning refusal preserves the acquisition. Select the saved item under Investigations to retry without uploading again.
On Investigations, select one to three available items and enable **Use Director goals and budgets**. Choose a goal or enter an objective.
A rejected plan queues nothing. Adjust the limits and submit again. Choose **Preview plan** to see the matched goal and keyword rule, eligible agents, task dependencies and effective limits.
The preview endpoint POST /v1/cases/{case_id}/engine/director/preview accepts the same body as submission. It checks evidence
scope and task grants without reserving a runner. Edits clear the preview. Submission replans against current availability.
The task view polls the request and separates conditional skips from failures.

On a finished investigation, **Verifier & Advisor** shows report checks, suggested actions and an offline indicator download.
Search matches text in the current result only. The first 30 matches include record IDs and the original structured data.
Use the existing workflows and approvals to act on proposals. Under Tools, open **Agent reference** to inspect a registered specialist.

## Open work
- See [Case assistant](ASSISTANT.md) for search limits and optional local goal suggestions.
- The optional model layer (A5 to A7): suggestions would be validated by this same planner, and any narrative would be labelled AI-drafted.
- Goal templates are rules, not learning. Adding a goal is a code change with a test.

## Checking the tools before a run

Open **Tools & capabilities → Engine tools** and filter by runtime status, capability, tool or agent name. Read the availability detail for installed dependency information when supplied. The adapter version identifies the registered integration. The sandboxed analyzers tab shows the worker-reported version where known. An absent version cannot establish what binary is installed. The capability registry concerns prior validation.

Open a specialist reference to inspect the live tool grants, runtime details, restrictions, timeout, capability schema and concurrency limit. A grant alone does not show that a tool ran. Use the investigation's task history to verify historical execution.

## Operations room

With executive review enabled, Agent activity opens on six stations. Forensics groups the analysis tasks. The Director groups dispatch and final review. The remaining stations track hunting, incident, endpoint and offline indicator review. These are rule-based assignments. No model call is made by opening the scene.

Select a station to see the underlying agent IDs, attempts through task details and recorded outputs. Follow active task returns to automatic selection. Each station highlights running work first, then faults, pending work and completed tasks. Conditional skips stay separate from failures. The scene samples the same status as the task list, so short tasks may finish between polls. Movement is illustrative of activity, never a measure of bytes transferred. Orbit changes the viewing angle. Pause freezes animation only. The scene respects reduced motion and falls back to a list when WebGL2 is unavailable.

The bar below each station counts completed tasks out of all planned tasks, including skipped work in the denominator. Select a station to browse incoming and outgoing dependencies. Select a link to move to the other station. Each link shows the destination task state. A moving signal follows dispatch to a running reviewer or completed inputs back to an active Director. These links also work in list mode.
