"""In-process analysis jobs. The analysis itself is `EvidenceService.run_analysis` (the same code path as the CLI);
this only runs it off the request thread and remembers its progress.

LIMITATIONS (stated, not hidden): job state lives in memory and is lost on restart (the analysis RUN, its observations
and custody events are persisted by the service once it finishes); there is no external queue, retry, or cancel.
Authorization is checked by the caller before `submit` and again on every status read."""
from __future__ import annotations

import threading
import uuid
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Optional

from argus_core.errors import (ArgusError, AuthenticationError, AuthorizationError, EvidenceIntegrityError,
                               NotFoundError, ToolUnavailableError, ValidationError)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


class QueueFull(Exception):
    pass


@dataclass
class Job:
    id: str
    evidence_id: str
    tool: str
    owner: str
    status: str = "queued"
    created_at: str = field(default_factory=_now)
    finished_at: Optional[str] = None
    run_id: Optional[str] = None
    error: Optional[dict] = None


def _safe_error(e: BaseException) -> dict:
    """Only messages we wrote ourselves are shown; anything unexpected becomes a generic code."""
    for cls, code in ((EvidenceIntegrityError, "evidence_integrity"), (ToolUnavailableError, "tool_unavailable"),
                      (ValidationError, "validation"), (AuthorizationError, "access_denied"),
                      (AuthenticationError, "authentication"), (NotFoundError, "not_found")):
        if isinstance(e, cls):
            return {"code": code, "message": str(e)[:300]}
    return {"code": "internal_error", "message": "the analysis failed unexpectedly"}


class JobManager:
    def __init__(self, run: Callable, workers: int = 2, queue_max: int = 50, keep: int = 1000) -> None:
        self._run, self._queue_max, self._keep = run, queue_max, keep
        self._pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="argus-job")
        self._jobs: "OrderedDict[str, Job]" = OrderedDict()
        self._lock = threading.Lock()

    def submit(self, principal, evidence_id: str, tool: str) -> Job:
        with self._lock:
            if sum(j.status in ("queued", "running") for j in self._jobs.values()) >= self._queue_max:
                raise QueueFull()
            job = Job(str(uuid.uuid4()), evidence_id, tool, principal.actor_id)
            self._jobs[job.id] = job
            while len(self._jobs) > self._keep:  # drop the oldest FINISHED job
                for k, j in self._jobs.items():
                    if j.status in ("succeeded", "failed"):
                        del self._jobs[k]
                        break
                else:
                    break
        self._pool.submit(self._work, job, principal)
        return job

    def _work(self, job: Job, principal) -> None:
        with self._lock:
            job.status = "running"
        try:
            run = self._run(principal, job.evidence_id, job.tool)
            with self._lock:
                job.run_id, job.status = run.id, "succeeded"
        except BaseException as e:  # noqa: BLE001 - recorded on the job, never propagated to the pool
            with self._lock:
                job.status = "failed"
                job.error = _safe_error(e)
                if isinstance(e, ArgusError) is False:
                    job.error = {"code": "internal_error", "message": "the analysis failed unexpectedly"}
        finally:
            with self._lock:
                job.finished_at = _now()

    def get(self, job_id: str) -> Optional[Job]:
        with self._lock:
            return self._jobs.get(job_id)

    def shutdown(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=True)
