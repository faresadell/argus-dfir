"""The execution engine: runs one persisted request to completion under explicit limits.

Guarantees (each covered by tests/unit/test_engine_runtime.py with real agent threads):
  * a task passes queued -> validated -> assigned -> running on EVERY attempt; transitions are compare-and-set and DB-guarded;
  * at most `max_parallel` tasks run at once, at most `AgentSpec.max_concurrency` per agent, at most MAX_ABANDONED executions may outlive their
    timeout (after that no new task starts) - nothing unbounded, no background process outlives the runner;
  * every attempt has a hard wall-clock limit; cooperative cancellation reaches agents and tools; a stuck agent thread cannot block the runner;
  * retries only for errors that declare themselves retryable, at most `max_attempts` (hard cap 3), with bounded backoff;
  * a failed dependency fails its dependents (`dependency_failed`) instead of running them on missing input;
  * the request is leased: a second runner cannot execute it, and a crashed runner's tasks are recovered, never silently re-run past their attempts;
  * the requester's access to the case is re-verified before each attempt (a revoked user stops getting work done on their behalf)."""
from __future__ import annotations

import json
import re
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Mapping, Optional

from ..errors import ArgusError, AuthorizationError, LeaseLostError, NotFoundError, ValidationError
from .agents import Agent, AgentRegistry
from .contracts import (SHUTDOWN_REASON, CancelToken, EngineError, ExecutionContext, Grant, OutputInvalid, Scope, Task, TaskCancelled, TaskRejected, TaskState,
                        TaskTimedOut, ToolUnavailable)
from .orchestrator import consolidate
from .team import ready_to_review
from .results import Result, resolve_ref, validate_result
from .schema import canonical, validate_instance
from .tools import ToolRegistry, ToolResult

S = TaskState
MAX_ABANDONED = 8
MAX_EVENT_BYTES = 4096
_EVENT_RE = re.compile(r"^[a-z][a-z0-9_.]{1,40}$")


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def _iso_plus(iso: str, seconds: float) -> str:
    return (datetime.fromisoformat(iso) + timedelta(seconds=seconds)).isoformat(timespec="microseconds")


AGENT_CLEANUP_GRACE_S = 6.0   # > the tool-level grace, so a tool's own cleanup finishes first

class EngineServices:
    """What the engine needs from the application. The application layer (service.py) provides the real implementation."""

    def verify_requester(self, requested_by: str, case_id: str, evidence_ids: frozenset) -> None:
        """Raise if `requested_by` may no longer act on this case/evidence. The default denies: an engine with no access checker runs nothing."""
        raise ArgusError("no access verifier configured")


SHUTDOWN_GRACE_S = 5.0


class _Stop(Exception):
    """The task was moved by someone else (or the lease is gone): this worker stops touching it."""


class BoundTools:
    """The only door from an agent to tools. Bound to one task: every call is policy-checked against THIS task's grant and audited under it."""

    def __init__(self, registry: ToolRegistry, task: Task, agent_permissions: frozenset, cancel: CancelToken, deadline: float, services: Any,
                 emit: Callable[[str, dict], None]) -> None:
        self._r, self._task, self._perms, self._cancel, self._deadline, self._services, self._emit = registry, task, agent_permissions, cancel, deadline, \
            services, emit
        self.provenance: list = []

    def available(self, capability: Optional[str] = None) -> list:
        """Tool ids the task may call (granted) and that are currently available."""
        return [s.id for s in self._r.discover(capability, available_only=True) if s.id in self._task.grant.tools]

    def invoke(self, tool_id: str, params: Mapping[str, Any]) -> ToolResult:
        res = self._r.invoke(tool_id, params, agent_permissions=self._perms, grant=self._task.grant, scope=self._task.scope,
                             requested_by=self._task.requested_by, cancel=self._cancel, deadline=self._deadline, services=self._services,
                             emit=self._emit, task_id=self._task.id)
        self.provenance.append(res.provenance())
        return res


@dataclass
class _Running:
    thread: threading.Thread
    token: CancelToken
    node: str


class EngineRunner:
    def __init__(self, repo: Any, agents: AgentRegistry, tools: ToolRegistry, services: EngineServices, *, owner: str,
                 clock: Callable[[], str] = _utc, max_parallel: int = 4, lease_s: float = 60.0, poll_s: float = 0.02,
                 retry_backoff_s: float = 0.2) -> None:
        if not 1 <= max_parallel <= 16:
            raise ValidationError("max_parallel must be 1..16")
        self.repo, self.agents, self.tools, self.services = repo, agents, tools, services
        self.owner, self.clock, self.max_parallel, self.lease_s, self.poll_s, self.backoff = owner, clock, max_parallel, lease_s, poll_s, retry_backoff_s
        self._sems: dict = {}
        self._sem_lock = threading.Lock()
        self._abandoned: list = []
        self._tokens: dict = {}
        self._shutdown = threading.Event()

    # ---- public ---------------------------------------------------------------------------------------------------------
    def run_next(self) -> Optional[str]:
        now = self.clock()
        rid = self.repo.claim_engine_request(self.owner, now=now, expires_at=_iso_plus(now, self.lease_s))
        if rid is None:
            return None
        self._drive(rid)
        return rid

    def run_request(self, request_id: str) -> Optional[dict]:
        now = self.clock()
        rid = self.repo.claim_engine_request(self.owner, now=now, expires_at=_iso_plus(now, self.lease_s), request_id=request_id)
        if rid is None:
            return None
        self._drive(rid)
        return self.repo.get_engine_request(rid)

    def serve(self, stop: threading.Event, *, max_requests: int = 2, idle_poll_s: float = 1.0, drain_s: float = 30.0,
              on_tick: Optional[Callable[[dict], None]] = None, guard: Optional[Callable[[], Optional[str]]] = None,
              guard_interval_s: float = 30.0) -> dict:
        """Long-running loop (a daemon process): claims requests fairly while fewer than `max_requests` are in flight (bounded concurrency; each request
        has its own runner so `max_parallel` tasks apply per request), sleeps `idle_poll_s` when idle (no busy loop), and on `stop` finishes claiming,
        lets in-flight requests drain for `drain_s`, then releases the rest unfinished for the next runner (their worker jobs are adopted, not
        cancelled). Returns counters. Crash recovery is the existing lease expiry; this adds nothing a crash does not already rely on.

        Operations hooks (all optional, none changes what a request may do): `on_tick(state)` is called every loop iteration with the live state
        ({state: serving|degraded|draining, in_flight, claimed, errors, claim_errors, consecutive_claim_errors, last_claim_error, stopped_by}) so a
        service wrapper can publish a heartbeat; `guard()` is evaluated every `guard_interval_s` and returns a reason string when the runner must stop
        (e.g. its service identity was disabled or revoked): serving then stops exactly like a graceful shutdown (drain, then release unfinished
        requests) and `stats["stopped_by"]` carries the reason. A database error while claiming never kills the daemon: it is counted, reported as
        `degraded`, and retried with a bounded backoff; running requests keep their own lease handling."""
        if not 1 <= max_requests <= 8:
            raise ValidationError("max_requests must be 1..8")
        live: list = []                                  # (thread, runner)
        stats = {"claimed": 0, "released": 0, "errors": 0, "claim_errors": 0, "stopped_by": None}
        seq = 0
        consecutive, last_err, next_guard = 0, None, time.monotonic() + guard_interval_s

        def tick(state: str) -> None:
            if on_tick is not None:
                try:
                    on_tick({"state": state, "in_flight": len(live), "consecutive_claim_errors": consecutive, "last_claim_error": last_err, **stats})
                except Exception:                        # noqa: BLE001 - a broken heartbeat must never stop request processing
                    pass

        def drive(child: "EngineRunner", rid: str) -> None:
            try:
                child._drive(rid)
            except LeaseLostError:
                pass                                     # another runner owns it now
            except BaseException:                        # noqa: BLE001 - never let a request kill the daemon; the lease expires and it is recovered
                stats["errors"] += 1
        while not stop.is_set():
            live = [x for x in live if x[0].is_alive()]
            if guard is not None and time.monotonic() >= next_guard:
                next_guard = time.monotonic() + guard_interval_s
                try:
                    why = guard()
                except Exception as ex:                  # noqa: BLE001 - an unverifiable identity is NOT a valid one: fail closed
                    why = f"guard could not verify the service identity: {type(ex).__name__}"
                if why:
                    stats["stopped_by"] = why
                    break
            claimed = None
            if len(live) < max_requests:
                seq += 1
                child = EngineRunner(self.repo, self.agents, self.tools, self.services, owner=f"{self.owner}/{seq}"[:120], clock=self.clock,
                                     max_parallel=self.max_parallel, lease_s=self.lease_s, poll_s=self.poll_s, retry_backoff_s=self.backoff)
                now = self.clock()
                try:
                    claimed = self.repo.claim_engine_request(child.owner, now=now, expires_at=_iso_plus(now, self.lease_s))
                    consecutive, last_err = 0, None
                except Exception as ex:                  # noqa: BLE001 - e.g. the database restarted: stay alive, report degraded, back off
                    stats["claim_errors"] += 1
                    consecutive += 1
                    last_err = type(ex).__name__
                    tick("degraded")
                    stop.wait(min(30.0, idle_poll_s * (2 ** min(consecutive, 5))))
                    continue
                if claimed:
                    th = threading.Thread(target=drive, args=(child, claimed), name=f"engine-req-{claimed[:8]}", daemon=True)
                    live.append((th, child))
                    th.start()
                    stats["claimed"] += 1
            tick("serving")
            if not claimed:
                stop.wait(idle_poll_s)
        tick("draining")
        end = time.monotonic() + drain_s
        for th, _c in live:
            th.join(max(0.0, end - time.monotonic()))
        for th, child in live:
            if th.is_alive():
                child._shutdown.set()
                stats["released"] += 1
        for th, _c in live:
            th.join(SHUTDOWN_GRACE_S * 2)
        return stats

    # ---- the drive loop ---------------------------------------------------------------------------------------------------
    def _renew(self, rid: str) -> None:
        if not self.repo.renew_engine_lease(rid, self.owner, expires_at=_iso_plus(self.clock(), self.lease_s)):
            raise LeaseLostError("engine request lease lost")

    def _drive(self, rid: str) -> None:
        self.repo.recover_engine_tasks(rid, self.owner, at=self.clock())
        running: dict = {}
        cancelling = False
        stuck = False
        last_renew = time.monotonic()
        try:
            while True:
                if self._shutdown.is_set():                              # graceful stop: give the request back unfinished, never fail its tasks
                    for r in running.values():                           # 1. interrupt: each task returns to `queued`, its attempt not consumed
                        r.token.cancel(SHUTDOWN_REASON)
                    for r in running.values():
                        r.thread.join(SHUTDOWN_GRACE_S)
                    self.repo.release_engine_lease(rid, self.owner, at=self.clock())      # 2. hand the request to the next runner
                    return
                if time.monotonic() - last_renew > self.lease_s / 3:
                    self._renew(rid)
                    last_renew = time.monotonic()
                req = self.repo.get_engine_request(rid)
                tasks = {t["node"]: t for t in self.repo.list_engine_tasks(rid)}
                for node in [n for n, r in running.items() if not r.thread.is_alive()]:
                    running.pop(node)
                if req["cancel_requested"] and not cancelling:
                    cancelling = True
                    for r in running.values():
                        r.token.cancel("cancelled by request")
                progressed = False
                for node, t in tasks.items():
                    if t["state"] != "queued" or node in running:
                        continue
                    deps = t["spec"]["depends_on"]
                    if cancelling:
                        progressed |= self._settle(t, S.CANCELLED, "cancelled_by_request", "the request was cancelled before this task started")
                        continue
                    states = [tasks[d]["state"] for d in deps]
                    bad = [(d, tasks[d]) for d in deps if tasks[d]["state"] in ("failed", "timed_out", "cancelled")]
                    # Read-only review joins wait for every branch. Normal dependencies retain strict skip propagation.
                    join = False
                    if bad and t["capability"].startswith("review."):
                        if any(s not in ("completed", "cancelled", "timed_out", "failed") for s in states):
                            continue
                        join = ready_to_review(t, [tasks[d] for d in deps])
                    if bad and not join:
                        skipped = all(b["state"] == "cancelled" and b["error_code"] in ("condition_not_met", "dependency_skipped") for _, b in bad)
                        if skipped:
                            progressed |= self._settle(t, S.CANCELLED, "dependency_skipped", f"dependency {bad[0][0]} was skipped")
                        else:
                            progressed |= self._settle(t, S.FAILED, "dependency_failed", f"dependency {bad[0][0]} did not complete ({bad[0][1]['state']})")
                    elif (join or all(s == "completed" for s in states)) and len(running) < self.max_parallel and self._abandoned_count() < MAX_ABANDONED:
                        token = CancelToken()
                        th = threading.Thread(target=self._worker, args=(rid, t, dict(tasks), token), name=f"engine-{t['node']}", daemon=True)
                        running[node] = _Running(th, token, node)
                        th.start()
                        progressed = True
                if not running:
                    left = [t for t in self.repo.list_engine_tasks(rid) if t["state"] not in ("completed", "failed", "cancelled", "timed_out")]
                    if not left:
                        break
                    if not progressed and not stuck:                    # the snapshot above may predate the last task's completion: look once more with a fresh one
                        stuck = True
                    elif not progressed:                                # nothing running, nothing startable on two consecutive fresh snapshots: refuse to spin
                        if self._abandoned_count() >= MAX_ABANDONED:
                            for t in left:
                                self._settle(t, S.FAILED, "executor_saturated", "too many executions are still running past their timeout")
                        else:
                            for t in left:
                                self._settle(t, S.FAILED, "unschedulable", "no runnable task and no running task")
                if running or progressed:
                    stuck = False
                time.sleep(self.poll_s)
        except LeaseLostError:
            for r in running.values():
                r.token.cancel("lease lost")
            raise
        tasks_final = self.repo.list_engine_tasks(rid)
        req = self.repo.get_engine_request(rid)
        states = [t["state"] for t in tasks_final]
        if req["cancel_requested"]:
            status = "cancelled"
        elif any(s in ("failed", "timed_out") for s in states):
            status = "failed"
        elif any(t["state"] == "cancelled" and t["error_code"] not in ("condition_not_met", "dependency_skipped") for t in tasks_final):
            status = "cancelled"
        else:
            status = "completed"
        self.repo.finish_engine_request(rid, self.owner, status=status, result=consolidate(status, tasks_final, request_id=rid), at=self.clock())

    def _settle(self, t: dict, to: TaskState, code: str, message: str) -> bool:
        """Move a task that is still `queued` (never started) to a terminal state."""
        ev = "task.cancelled" if to is S.CANCELLED else "task.failed"
        return self.repo.engine_transition(t["id"], to, expect=S.QUEUED, at=self.clock(), actor=self.owner, event=ev, details={"code": code},
                                           owner=self.owner, error_code=code, error_message=message, finished_at=self.clock())

    def _abandoned_count(self) -> int:
        self._abandoned = [a for a in self._abandoned if a.is_alive()]
        return len(self._abandoned)

    # ---- one task, all attempts ---------------------------------------------------------------------------------------------
    def _tr(self, tid: str, to: TaskState, expect: TaskState, event: str, details: Optional[dict] = None, **fields: Any) -> None:
        if not self.repo.engine_transition(tid, to, expect=expect, at=self.clock(), actor=self.owner, event=event, details=details, owner=self.owner,
                                           **fields):
            raise _Stop()

    def _fail(self, tid: str, expect: TaskState, code: str, message: str, *, state: TaskState = S.FAILED, result: Optional[dict] = None) -> None:
        event = {S.FAILED: "task.failed", S.TIMED_OUT: "task.timed_out", S.CANCELLED: "task.cancelled"}[state]
        extra = {"result_json": canonical(result)} if result is not None else {}
        self._tr(tid, state, expect, event, {"code": code}, error_code=code, error_message=message[:300], finished_at=self.clock(), **extra)

    def _worker(self, rid: str, t: dict, tasks: dict, token: CancelToken) -> None:
        try:
            self._run_task(t, tasks, token)
        except _Stop:
            pass
        except LeaseLostError:
            token.cancel("lease lost")
        except BaseException as e:                              # noqa: BLE001 - last resort so a task is never left half-run
            self._last_resort(t["id"], e)

    def _last_resort(self, tid: str, e: BaseException) -> None:
        try:
            cur = self.repo.get_engine_task(tid)
            st = TaskState(cur["state"])
            if st not in (S.COMPLETED, S.FAILED, S.CANCELLED, S.TIMED_OUT):
                self._fail(tid, st, "engine_error", type(e).__name__)
        except BaseException:                                    # noqa: BLE001 - nothing more can be done; recovery handles it next claim
            pass

    def _sem(self, agent: Agent) -> threading.BoundedSemaphore:
        with self._sem_lock:
            return self._sems.setdefault(agent.spec.id, threading.BoundedSemaphore(agent.spec.max_concurrency))

    def _run_task(self, t: dict, tasks: dict, token: CancelToken) -> None:
        tid, spec = t["id"], t["spec"]
        scope, grant = Scope.from_dict(spec["scope"]), Grant.from_dict(spec["grant"])
        results = {n: (x["result"] or {}).get("result", {}) for n, x in tasks.items() if x["state"] == "completed"}
        req = self.repo.get_engine_request(t["request_id"])
        attempt = t["attempt"]
        while True:
            if token.cancelled:
                return self._fail(tid, S.QUEUED, "cancelled_by_request", "cancelled", state=S.CANCELLED)
            # ---- validate -----------------------------------------------------------------------------------------------
            inputs = dict(spec["inputs"])
            try:
                cond = spec["condition"]
                if cond is not None:                    # the condition decides FIRST: a skipped task must not resolve (or fail on) its own references
                    try:
                        v = resolve_ref(results, cond["node"], cond["path"])
                        met = (v == cond["equals"]) if "equals" in cond else True
                    except ValidationError:
                        met = False
                    if not met:
                        return self._fail(tid, S.QUEUED, "condition_not_met", "task condition evaluated false", state=S.CANCELLED)
                for p, ref in spec["input_refs"].items():
                    inputs[p] = resolve_ref(results, ref["node"], ref["path"])
                cands = self.agents.discover(t["capability"])
                errs = [self.agents.validate_task_input(a, t["capability"], inputs) for a in cands]
                if not cands:
                    return self._fail(tid, S.QUEUED, "no_agent", "no registered agent declares this capability")
                if all(errs):
                    return self._fail(tid, S.QUEUED, "input_invalid", "; ".join(errs[0])[:300])
                self.services.verify_requester(req["requested_by"], t["case_id"], scope.evidence_ids)
            except _Stop:
                raise
            except EngineError as e:
                return self._fail(tid, S.QUEUED, e.code, str(e))
            except (AuthorizationError, NotFoundError) as e:
                return self._fail(tid, S.QUEUED, "access_denied", str(e))
            except ArgusError as e:
                return self._fail(tid, S.QUEUED, "validation_failed", str(e))
            self._tr(tid, S.VALIDATED, S.QUEUED, "task.validated")
            # ---- assign -------------------------------------------------------------------------------------------------
            attempt += 1
            task = Task(tid, t["request_id"], t["case_id"], t["node"], t["capability"], inputs, tuple(spec["depends_on"]), spec["input_refs"],
                        spec["condition"], scope, grant, req["requested_by"], attempt, t["max_attempts"], t["timeout_s"])
            exclude: set = set()
            agent: Optional[Agent] = None
            while True:
                cand = self.agents.select(t["capability"], exclude=frozenset(exclude))
                if cand is None:
                    break
                if self.agents.validate_task_input(cand, t["capability"], inputs):
                    exclude.add(cand.spec.id)
                    continue
                try:
                    cand.accepts(task)
                except TaskRejected as e:
                    exclude.add(cand.spec.id)
                    self.repo.engine_log_event(tid, at=self.clock(), actor=self.owner, event="task.rejected",
                                               details={"agent": cand.spec.id, "reason": str(e)[:200]}, owner=self.owner)
                    continue
                agent = cand
                break
            if agent is None:
                return self._fail(tid, S.VALIDATED, "task_rejected" if exclude else "no_agent", "no available agent accepted the task")
            self._tr(tid, S.ASSIGNED, S.VALIDATED, "task.assigned", {"agent": agent.spec.id, "agent_version": agent.spec.version}, agent_id=agent.spec.id)
            sem = self._sem(agent)
            while not sem.acquire(timeout=0.05):
                if token.cancelled:
                    return self._fail(tid, S.ASSIGNED, "cancelled_by_request", "cancelled", state=S.CANCELLED)
            try:
                outcome = self._attempt(t, task, agent, scope, results, token, attempt)
            finally:
                sem.release()
            if outcome != "retry":
                return
            # retry: running -> queued was done by _attempt; bounded backoff, cancellable
            token.wait(min(self.backoff * (2 ** (attempt - 1)), 2.0))

    def _attempt(self, t: dict, task: Task, agent: Agent, scope: Scope, results: dict, token: CancelToken, attempt: int) -> str:
        tid = t["id"]
        deadline = time.monotonic() + t["timeout_s"]
        self._tr(tid, S.RUNNING, S.ASSIGNED, "task.started", {"attempt": attempt, "timeout_s": t["timeout_s"]}, attempt=attempt, started_at=self.clock())

        def emit(event: str, details: dict) -> None:
            name = event if event.startswith("tool.") else "agent." + event
            if not _EVENT_RE.match(name):
                raise ValidationError("bad event name")
            if len(canonical(details)) > MAX_EVENT_BYTES:
                details = {"truncated": True}
            self.repo.engine_log_event(tid, at=self.clock(), actor=agent.spec.id, event=name, details=details, owner=self.owner)

        bound = BoundTools(self.tools, task, agent.spec.permissions, token, deadline, self.services, emit)
        ctx = ExecutionContext(task, token, deadline, bound, {d: results[d] for d in task.depends_on if d in results}, self.services, emit, task.inputs)
        box: dict = {}

        def run() -> None:
            try:
                box["res"] = agent.run(ctx)
            except BaseException as e:                          # noqa: BLE001 - re-raised below on the engine side
                box["err"] = e

        th = threading.Thread(target=run, name=f"agent-{agent.spec.id}-{tid[:8]}", daemon=True)
        th.start()
        while th.is_alive():
            th.join(0.02)
            if token.cancelled:
                th.join(AGENT_CLEANUP_GRACE_S)                  # tools release what they hold (e.g. cancel their worker job) before the task is settled
                if th.is_alive():
                    self._abandoned.append(th)
                if token.reason == SHUTDOWN_REASON:
                    return self._on_error(t, TaskCancelled(SHUTDOWN_REASON), attempt)
                self._fail(tid, S.RUNNING, "cancelled_by_request", token.reason or "cancelled", state=S.CANCELLED)
                return "cancelled"
            if time.monotonic() > deadline:
                token.cancel("task timeout")
                th.join(AGENT_CLEANUP_GRACE_S)
                if th.is_alive():
                    self._abandoned.append(th)
                self._fail(tid, S.RUNNING, "timed_out", f"exceeded {t['timeout_s']}s", state=S.TIMED_OUT)
                return "timed_out"
        err = box.get("err")
        if err is not None:
            return self._on_error(t, err, attempt)
        try:
            res = box["res"]
            if not isinstance(res, Result):
                raise OutputInvalid("agent did not return a Result")
            cap = agent.spec.capability(t["capability"])
            assert cap is not None
            res.provenance.extend(bound.provenance)
            res.metadata = {**res.metadata, "agent": agent.spec.id, "agent_version": agent.spec.version, "attempt": attempt}
            d = validate_result(res, allowed_evidence=scope.evidence_ids, ai_assisted=agent.spec.ai_assisted)
            oe = validate_instance(dict(cap.output_schema), res.output)
            if oe:
                raise OutputInvalid("agent output violates its schema: " + "; ".join(oe)[:200])
        except (ValidationError, EngineError) as e:
            return self._on_error(t, e if isinstance(e, EngineError) else OutputInvalid(str(e)), attempt)
        stored = {"agent": agent.spec.id, "agent_version": agent.spec.version, "capability": t["capability"], "result": d}
        if res.status == "error":
            code = res.errors[0].get("code", "agent_reported_error") if res.errors else "agent_reported_error"
            self._fail(tid, S.RUNNING, str(code)[:60], str(res.errors[0].get("message", ""))[:300] if res.errors else "", result=stored)
            return "failed"
        self._tr(tid, S.COMPLETED, S.RUNNING, "task.completed", {"status": res.status, "items": len(d["items"]), "tools": len(bound.provenance)},
                 result_json=canonical(stored), finished_at=self.clock())
        return "completed"

    def _on_error(self, t: dict, err: BaseException, attempt: int) -> str:
        tid = t["id"]
        if isinstance(err, TaskCancelled) and str(err) == SHUTDOWN_REASON:
            # not a failure and not a user cancel: the runner is stopping. Back to queued with the interrupted attempt refunded; the worker job (if any)
            # stays queued/running and is adopted by the next runner through its tool.job_submitted event.
            self._tr(tid, S.QUEUED, S.RUNNING, "task.interrupted", {"reason": SHUTDOWN_REASON, "attempt": attempt}, attempt=max(0, attempt - 1))
            return "interrupted"
        if isinstance(err, TaskCancelled):
            self._fail(tid, S.RUNNING, "cancelled_by_request", str(err), state=S.CANCELLED)
            return "cancelled"
        if isinstance(err, TaskTimedOut):
            self._fail(tid, S.RUNNING, "timed_out", str(err), state=S.TIMED_OUT)
            return "timed_out"
        if isinstance(err, EngineError):
            if err.retryable and attempt < t["max_attempts"]:
                self._tr(tid, S.QUEUED, S.RUNNING, "task.retry", {"code": err.code, "attempt": attempt, "max_attempts": t["max_attempts"]})
                return "retry"
            self._fail(tid, S.RUNNING, err.code, str(err))
            return "failed"
        # an unexpected exception: record only its type, never its message (it may carry paths or data)
        self._fail(tid, S.RUNNING, "agent_exception", type(err).__name__)
        return "failed"
