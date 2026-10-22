"""The analysis worker.

Lifecycle of one job (all state changes go through the repository, which validates transitions, checks the lease
and writes the audit trail):

  claim (lease) -> re-authorize the requester -> verify original evidence hash -> identify type -> copy to a private
  workspace while hashing -> run the allowlisted tool in the isolation backend (heartbeats extend the lease; a
  cancel request or lost lease kills the container) -> verify the original again and re-hash the working copy ->
  validate and parse the untrusted output -> store raw output separately -> record run + observations + provenance +
  final job state in ONE transaction.

Retry policy: only infrastructure failures (sandbox unavailable or failed to start, unexpected worker error,
shutdown) are released back to the queue, with exponential back-off and a bounded number of attempts. Outcomes that
are properties of the evidence or tool (timeout, OOM kill, non-zero exit, unparsable output, integrity failure,
unsupported file type, authorization loss) are final and are recorded as such. A job that did not produce a recorded
run never becomes "succeeded".

The worker holds no user credentials: it uses `EvidenceService.verify_as` with its own `worker:<id>` actor after
re-checking, from the user store and case membership, that the requesting user may still run analyses.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Optional

from argus_core.analysis import identify
from argus_core.analysis import partition as P
from argus_core.analysis.adapter import ObservationData, ToolInfo
from argus_core.analysis.filetype import KIND_EXT
from argus_core.auth import ROLE_PERMISSIONS, Permission, Role
from argus_core.errors import (EvidenceIntegrityError, LeaseLostError, NotFoundError, ToolUnavailableError,
                               ValidationError)
from argus_core.models import AnalysisRun, JobView, Observation, RunProvenance
from argus_core.sandbox import owner
from argus_core.sandbox.backend import Backend, SandboxStartError, SandboxUnavailable

from .rawstore import RawStore
from .reconcile import Reconciler
from .settings import WorkerSettings

log = logging.getLogger("argus.worker")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")
CHUNK = 1 << 20
MAX_OBS, MAX_KEY, MAX_VALUE = 5000, 512, 16384
OBS_KINDS = frozenset({"metadata", "tool_message"})


class Worker:
    def __init__(self, svc, backend: Backend, settings: WorkerSettings) -> None:
        self.svc, self.backend, self.cfg = svc, backend, settings
        self.repo = svc.repo
        self.actor = f"worker:{settings.worker_id}"
        self.raw = RawStore(settings.raw_dir, settings.raw_quota_bytes)
        self.graph_normalizers = None           # tests may inject extra normalizers; None = the shipped ones
        settings.work_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(settings.work_dir, 0o700)
        self.stop = threading.Event()
        self._versions: dict = {}        # (tool, rootfs digest) -> version
        self._last_status = 0.0
        self._last_reap = -1e9
        self._active_ws: set = set()            # workspaces of jobs this process is executing right now
        self._last_status_doc: Optional[str] = None
        self.started_at = svc.clock()
        self.reconciler = Reconciler(settings, backend, repo=self.repo, svc=svc, raw=self.raw)

    # ---- status reporting (the API reads this; it never probes tools itself) -------------------------------------
    def _tool_infos(self) -> tuple[dict, dict]:
        st = self.backend.status()
        tools: dict = {}
        for name in self.svc.registry.names():
            ad = self.svc.registry.get(name)
            if not st.ok:
                tools[name] = {"available": False, "reason": "isolation backend not usable: " + "; ".join(st.reasons)[:250]}
                continue
            try:
                tools[name] = {"available": True, "version": self._version(ad, st), "profile": ad.profile}
            except (ToolUnavailableError, SandboxUnavailable, SandboxStartError) as e:
                tools[name] = {"available": False, "reason": str(e)[:250]}
        return tools, {"ok": st.ok, "reasons": list(st.reasons), "checks": st.checks}

    def _version(self, adapter, st) -> str:
        key = (adapter.name, st.rootfs_sha256, self.backend.name)
        if key in self._versions:
            return self._versions[key]
        if self.backend.uses_container_paths:
            with tempfile.TemporaryDirectory(prefix="argus-ver-", dir=self.cfg.work_dir) as d:
                os.chmod(d, 0o755)
                r = self.backend.run(run_id="version", argv=adapter.container_version_argv(), input_dir=d,
                                     limits=type(adapter.limits)(timeout_s=20, cpu_s=20, memory_bytes=256 * 1024**2,
                                                                 max_output_bytes=4096, pids=16, work_bytes=1024**2))
            version = adapter.parse_version(r.result.stdout)
            if r.result.exit_code != 0 or not version:
                raise ToolUnavailableError(f"{adapter.name} did not report a version inside the sandbox "
                                           f"(exit={r.result.exit_code})")
        else:
            version = adapter.probe().version
        self._versions[key] = version
        return version

    def report_status(self, force: bool = False) -> None:
        now = time.monotonic()
        if not force and now - self._last_status < self.cfg.status_s:
            return
        self._last_status = now
        st = self.backend.status(refresh=True)
        tools, sandbox = self._tool_infos()
        doc = {"backend": self.backend.name, "is_sandbox": bool(self.backend.is_sandbox), "sandbox": sandbox,
               "rootfs_sha256": st.rootfs_sha256, "runtime": st.runtime_version, "started_at": self.started_at,
               "tools": tools}
        self.repo.record_worker_status(self.cfg.worker_id, self.svc.clock(), doc)

    def usable(self) -> bool:
        return bool(self.backend.status().ok)

    # ---- main loop ------------------------------------------------------------------------------------------------
    def run_forever(self) -> None:
        log.info("worker %s starting (backend=%s sandbox=%s)", self.cfg.worker_id, self.backend.name, self.backend.is_sandbox)
        self.report_status(force=True)
        next_sweep = 0.0
        while not self.stop.is_set():
            try:
                self.report_status()
                if self.run_graph_once():
                    continue
                if time.monotonic() >= next_sweep:
                    next_sweep = time.monotonic() + self.cfg.sweep_interval_s
                    log.info("sweep: %s", self.sweep())
                if not self.usable():
                    log.error("isolation backend not usable; not claiming jobs: %s", self.backend.status().reasons)
                    self.stop.wait(self.cfg.poll_s * 5)
                    continue
                if not self.run_once():
                    self.stop.wait(self.cfg.poll_s)
            except Exception:  # noqa: BLE001 - the loop must survive anything; the job lease protects the queue
                log.exception("worker loop error")
                self.stop.wait(self.cfg.poll_s)
        log.info("worker %s stopped", self.cfg.worker_id)

    # ---- evidence graph (needs no sandbox: it only reads recorded data and writes the graph) -------------------------
    def _requester_problem(self, requested_by: str, case_id: str, permission: Permission) -> Optional[str]:
        if not requested_by.startswith("user:"):
            return "requester_not_a_user"
        try:
            roles, disabled = self.repo.user_authz_state(requested_by[len("user:"):])
        except NotFoundError:
            return "requester_not_found"
        if disabled:
            return "requester_disabled"
        perms = set()
        for r in roles:
            try:
                perms |= ROLE_PERMISSIONS.get(Role(r), frozenset())
            except ValueError:
                continue
        if permission not in perms:
            return "requester_lacks_permission"
        if not self.repo.has_case_access(case_id, requested_by):
            return "case_access_revoked"
        return None

    def run_graph_once(self) -> bool:
        """Process at most one pending graph request. Authorization is re-checked NOW (not at request time); a request whose requester
        lost access is recorded as a final failure and produces nothing."""
        from argus_core.errors import ValidationError as _VE
        from argus_core.graph.engine import compute_case_graph, rule_versions
        from argus_core.graph.model import GraphRun
        for req in self.repo.pending_graph_requests(5):
            started = self.svc.clock()
            rid = str(uuid.uuid4())
            zero = "0" * 64
            why = self._requester_problem(req.requested_by, req.case_id, Permission.GRAPH_REQUEST)
            if why:
                self.svc._anchor(self.repo.record_graph_failure(GraphRun(rid, req.id, req.case_id, self.cfg.worker_id, "failed", started,
                                 self.svc.clock(), req.params, zero, {}, {}, [], f"final:not_authorized_at_execution:{why}")))
                log.warning("graph request %s rejected: %s", req.id, why)
                return True
            try:
                comp = compute_case_graph(self.repo, req.case_id, params=req.params, normalizers=self.graph_normalizers)
            except Exception as e:  # noqa: BLE001 - recorded, retried up to the attempt limit
                log.exception("graph request %s: computation failed", req.id)
                self.svc._anchor(self.repo.record_graph_failure(GraphRun(rid, req.id, req.case_id, self.cfg.worker_id, "failed", started,
                                 self.svc.clock(), req.params, zero, {}, {}, [], f"computation_error:{type(e).__name__}")))
                return True
            run = GraphRun(rid, req.id, req.case_id, self.cfg.worker_id, "succeeded", started, self.svc.clock(), comp.params,
                           comp.input_digest, comp.rule_versions, comp.counts(), comp.notes[:500])
            try:
                self.svc._anchor(self.repo.record_graph_result(run, comp.artifacts, comp.entities, comp.memberships, comp.relationships))
            except _VE as e:
                log.warning("graph request %s: result not recorded (%s)", req.id, e)
                # another worker may have finished it first (then there is nothing to do); otherwise the rejection is a FAILED ATTEMPT,
                # recorded so it counts toward the attempt limit (never an endless silent retry loop)
                if self.repo.graph_request_state(req.id)["state"] != "succeeded":
                    self.svc._anchor(self.repo.record_graph_failure(GraphRun(str(uuid.uuid4()), req.id, req.case_id, self.cfg.worker_id,
                                     "failed", started, self.svc.clock(), req.params, zero, {}, {}, [], "record_rejected:ValidationError")))
                return True
            log.info("graph request %s done: %s", req.id, comp.counts())
            return True
        return False

    def reap_dead_owners(self, force: bool = False) -> dict:
        """Reclaim what a KILLED worker process on this node left behind (containers, sandbox bundles, workspaces, raw output of abandoned attempts).
        The rules live in reconcile.Reconciler (shared with the stand-alone `argus_worker reconcile`); this is the same pass, throttled, so a node
        with a live worker needs no extra process, and a node without one is served by the stand-alone reconciler."""
        now = time.monotonic()
        if not force and now - self._last_reap < 5.0:
            return {}
        self._last_reap = now
        out = {"containers": [], "workspaces": []}
        try:
            s = self.reconciler.sweep()
            for it in s["items"]:
                if it["action"] == "reclaimed" and it["resource"] == "bundle" and it.get("cid"):
                    out["containers"].append(it["cid"])
                elif it["action"] == "reclaimed" and it["resource"] == "workspace":
                    out["workspaces"].append(it["name"])
        except Exception:  # noqa: BLE001 - reclaiming leftovers must never stop the worker
            log.exception("reconciling leftovers of dead workers failed")
        if out["containers"] or out["workspaces"]:
            log.warning("reclaimed leftovers of dead worker processes: %s", out)
        return out

    def run_once(self) -> bool:
        """Claim and fully process at most one job. Returns False when nothing was claimable. A worker whose isolation
        backend is not usable claims nothing (fail closed) so queued work is not burned through attempts."""
        if not self.usable():
            return False
        self.reap_dead_owners()
        view, appended = self.repo.claim_job(self.cfg.worker_id, self.svc.clock(), self.cfg.lease_s,
                                             backoff_base_s=self.cfg.backoff_s)
        self.svc._anchor(appended)
        if view is None:
            return False
        self.process(view)
        return True

    # ---- one job ---------------------------------------------------------------------------------------------------
    def authorize(self, v: JobView) -> Optional[str]:
        """Re-check, at execution time, that the requester may still run analyses on this evidence. Returns a reason
        string when NOT authorized. Fails closed on any missing information."""
        j = v.job
        if not j.requested_by.startswith("user:"):
            return "requester_not_a_user"
        try:
            roles, disabled = self.repo.user_authz_state(j.requested_by[len("user:"):])
        except NotFoundError:
            return "requester_not_found"
        if disabled:
            return "requester_disabled"
        perms = set()
        for r in roles:
            try:
                perms |= ROLE_PERMISSIONS.get(Role(r), frozenset())
            except ValueError:
                continue
        if Permission.ANALYSIS_RUN not in perms:
            return "requester_lacks_permission"
        if not self.repo.has_case_access(j.case_id, j.requested_by):
            return "case_access_revoked"
        try:
            ev = self.repo.get_evidence(j.evidence_id)
        except NotFoundError:
            return "evidence_not_found"
        if ev.case_id != j.case_id:
            return "evidence_not_in_case"
        return None

    def _fail(self, v: JobView, reason: str, **detail) -> None:
        self.svc._anchor(self.repo.fail_job(v.job.id, self.cfg.worker_id, self.svc.clock(), reason, detail, attempt=v.attempt))
        log.warning("job %s failed: %s", v.job.id, reason)

    def _release(self, v: JobView, reason: str, detail: Optional[dict] = None) -> None:
        try:
            view, ap = self.repo.release_job(v.job.id, self.cfg.worker_id, self.svc.clock(), retryable=True,
                                             reason=reason, detail=detail or {}, backoff_base_s=self.cfg.backoff_s, attempt=v.attempt)
            self.svc._anchor(ap)
            log.warning("job %s released (%s) -> %s", v.job.id, reason, view.state)
        except LeaseLostError:
            log.warning("job %s: lease already lost while releasing", v.job.id)

    def process(self, v: JobView) -> None:
        job = v.job
        user_cancel, kill, lost = threading.Event(), threading.Event(), threading.Event()
        hb_stop = threading.Event()
        hb = threading.Thread(target=self._heartbeat, args=(v, hb_stop, user_cancel, kill, lost), daemon=True)
        hb.start()
        ws = owner.make_dir(self.cfg.work_dir, "job-", {"job_id": job.id, "attempt": v.attempt, "worker": self.cfg.worker_id})   # born with its record
        self._active_ws.add(ws.name)
        try:
            self._process(v, ws, user_cancel, kill, lost)
        except LeaseLostError:
            log.warning("job %s: lease lost; abandoning without recording anything", job.id)
        except Exception as e:  # noqa: BLE001
            log.exception("job %s: unexpected worker error", job.id)
            if not lost.is_set():
                self._release(v, f"worker_error:{type(e).__name__}")
        finally:
            hb_stop.set()
            hb.join(timeout=5)
            self._active_ws.discard(ws.name)
            self._remove_workspace(ws)

    def _remove_workspace(self, ws: Path) -> None:
        try:
            if not owner.remove_tree(ws):           # the ownership record goes last, so an interruption here is finished by the reconciler
                shutil.rmtree(ws)
        except OSError:
            log.exception("could not remove job workspace %s; it will be swept later", ws)

    def sweep(self) -> dict:
        """Remove leftovers of crashed workers: orphan raw outputs (no database row, older than raw_sweep_min_age_s) and stale job
        workspaces. Safe to run while jobs are in flight because both are age-gated."""
        out = {"raw": self.raw.sweep_orphans(lambda rid: bool(self.repo.raw_outputs_for_run(rid)),
                                             min_age_s=self.cfg.sweep_min_age_s), "workspaces": []}
        now = time.time()
        for d in sorted(self.cfg.work_dir.glob("job-*")):
            try:
                rec = owner.read(d) if d.is_dir() and not d.is_symlink() else None
                if rec is not None and owner.classify(rec) == "alive" and (rec["pid"] != os.getpid() or d.name in self._active_ws):
                    continue                        # Phase 17: a workspace in use (this job, or another live process's) is never swept, however old
                if d.is_dir() and not d.is_symlink() and now - d.lstat().st_mtime >= self.cfg.sweep_min_age_s:
                    shutil.rmtree(d)
                    out["workspaces"].append(d.name)
            except OSError:
                log.exception("could not sweep workspace %s", d)
        return out

    def _heartbeat(self, v, stop, user_cancel, kill, lost) -> None:
        last_ok = time.monotonic()
        while not stop.wait(self.cfg.heartbeat_s):
            try:
                cur = self.repo.heartbeat_job(v.job.id, self.cfg.worker_id, self.svc.clock(), self.cfg.lease_s, attempt=v.attempt)
                last_ok = time.monotonic()
                if cur.state == "cancel_requested":
                    user_cancel.set()
                    kill.set()
            except LeaseLostError:
                lost.set()
                kill.set()
                return
            except Exception:  # noqa: BLE001 - transient database trouble: keep trying until the lease would be gone
                log.exception("heartbeat failed for job %s", v.job.id)
                if time.monotonic() - last_ok > self.cfg.lease_s:
                    lost.set()
                    kill.set()
                    return
            if self.stop.is_set():
                kill.set()

    def _process(self, v: JobView, ws: Path, user_cancel, kill, lost) -> None:
        job, svc, repo = v.job, self.svc, self.repo
        reason = self.authorize(v)
        if reason:
            svc._anchor(repo.append_audit(svc.clock(), self.actor, "analysis_rejected", "evidence", job.evidence_id,
                                          {"job_id": job.id, "tool": job.tool, "reason": reason}))
            return self._fail(v, "not_authorized_at_execution", why=reason)
        try:
            adapter = svc.registry.get(job.tool)
        except ValidationError:
            return self._fail(v, "tool_not_integrated")
        if adapter.profile != job.profile:
            return self._fail(v, "profile_mismatch", expected=adapter.profile)
        st = self.backend.status()
        if not st.ok:
            return self._release(v, "sandbox_unavailable", {"reasons": list(st.reasons)[:5]})
        try:
            version = self._version(adapter, st)
        except (ToolUnavailableError, SandboxUnavailable, SandboxStartError) as e:
            return self._release(v, "tool_unavailable", {"message": str(e)[:200]})

        rec = repo.get_evidence(job.evidence_id)
        pre = svc.verify_as(self.actor, job.evidence_id, "pre_job")   # fail closed: mismatch quarantines the item
        if pre.result != "match" or pre.state_after != "available":
            svc._anchor(repo.append_audit(svc.clock(), self.actor, "analysis_access_denied", "evidence",
                                          job.evidence_id, {"job_id": job.id, "result": pre.result, "state": pre.state_after}))
            return self._fail(v, "evidence_integrity_failed", result=pre.result)
        svc._anchor(repo.append_audit(svc.clock(), self.actor, "analysis_access_granted", "evidence", job.evidence_id,
                                      {"job_id": job.id, "purpose": f"analysis:{job.tool}"}))
        src = svc.store.path_for(rec.storage_relpath)
        ft = identify(src, rec.original_filename)
        if not adapter.accepts(ft):
            svc._anchor(repo.append_audit(svc.clock(), self.actor, "analysis_rejected", "evidence", job.evidence_id,
                                          {"job_id": job.id, "tool": job.tool, "reason": "unsupported_file_type", "detected": ft.kind}))
            return self._fail(v, "unsupported_file_type", detected=ft.kind)

        in_dir = ws / "input"
        in_dir.mkdir(mode=0o755)
        os.chmod(in_dir, 0o755)
        name = "input" + KIND_EXT[ft.kind]
        inp = in_dir / name
        h = hashlib.sha256()
        with open(src, "rb") as s, open(inp, "xb") as d:
            for blk in iter(lambda: s.read(CHUNK), b""):
                h.update(blk)
                d.write(blk)
        os.chmod(inp, 0o444)
        copy_sha = h.hexdigest()
        if copy_sha != rec.sha256:
            svc.verify_as(self.actor, job.evidence_id, "post_job")
            return self._fail(v, "evidence_changed_before_copy")
        sel = None
        if adapter.partition_input:           # resolved against the verified working copy, never against the live store file
            sel, why = self._select_partition(v, inp)
            if sel is None:
                svc.verify_as(self.actor, job.evidence_id, "post_job")
                svc._anchor(repo.append_audit(svc.clock(), self.actor, "analysis_rejected", "evidence", job.evidence_id,
                                              {"job_id": job.id, "tool": job.tool, "reason": why[0],
                                               "partition_artifact_id": job.partition_artifact_id}))
                return self._fail(v, why[0], detail=why[1][:200])

        run_dir, run_name, view_sha = in_dir, name, None
        if sel is not None:
            # the tool gets ONLY the bounded view of the partition (own directory, own file): not the disk, not the other partitions
            run_dir = ws / "view"
            run_dir.mkdir(mode=0o755)
            os.chmod(run_dir, 0o755)
            run_name = adapter.VIEW_NAME
            try:
                view_sha = P.make_view(str(inp), sel, str(run_dir / run_name))
            except P.PartitionRejected as e:
                svc.verify_as(self.actor, job.evidence_id, "post_job")
                return self._fail(v, e.code, detail=e.detail[:200])
        argv = self.backend.argv_for(adapter, ToolInfo("", version, ()) if self.backend.uses_container_paths else adapter.probe(),
                                     str(run_dir), run_name)
        started = svc.clock()
        run_id = str(uuid.uuid4())
        try:
            sr = self.backend.run(run_id=run_id, argv=argv, input_dir=str(run_dir), limits=adapter.limits, cancel=kill)
        except SandboxUnavailable as e:
            return self._release(v, "sandbox_unavailable", {"message": str(e)[:200]})
        except SandboxStartError as e:
            return self._release(v, "sandbox_start_failed", {"message": str(e)[:200]})
        res = sr.result
        xres = None
        xargv = self._crosscheck_argv(adapter, run_dir, run_name)
        if xargv and not lost.is_set() and not user_cancel.is_set() and not kill.is_set() and res.exit_code == 0 \
                and not (res.timed_out or res.output_limit or res.signal is not None):
            try:   # Phase 13: the SECOND, independent execution (same input, same limits, same sandbox, fixed argv; nothing client-controlled)
                xres = self.backend.run(run_id=run_id, argv=xargv, input_dir=str(run_dir), limits=adapter.limits, cancel=kill).result
            except SandboxUnavailable as e:
                return self._release(v, "sandbox_unavailable", {"message": str(e)[:200]})
            except SandboxStartError as e:
                return self._release(v, "sandbox_start_failed", {"message": str(e)[:200]})
        if lost.is_set():
            log.warning("job %s: lease lost during execution; discarding the result", job.id)
            return
        if user_cancel.is_set():
            svc._anchor(repo.finish_cancelled(job.id, self.cfg.worker_id, svc.clock(), {"stopped_during": "execution"}, attempt=v.attempt))
            return
        if self.stop.is_set() and kill.is_set():
            return self._release(v, "worker_shutdown")

        post = svc.verify_as(self.actor, job.evidence_id, "post_job")
        h2 = hashlib.sha256()
        with open(inp, "rb") as f:
            for blk in iter(lambda: f.read(CHUNK), b""):
                h2.update(blk)
        copy_unchanged = h2.hexdigest() == copy_sha
        finished = svc.clock()
        parsed = None
        if post.result != "match":
            status, error = "invalid_integrity", "evidence failed post-run verification; results discarded"
        elif not copy_unchanged:
            status, error = "invalid_integrity", "the working copy changed during the run; results discarded"
        elif res.timed_out:
            status, error = "timeout", f"killed after {adapter.limits.timeout_s}s"
        elif res.output_limit:
            status, error = "output_limit", "tool output exceeded the size limit"
        elif res.signal is not None:
            status, error = "killed", f"terminated by signal {res.signal}"
        else:
            try:
                parsed = (adapter.parse_with_input(res, str(run_dir / run_name), crosscheck=xres) if xargv
                          else adapter.parse_with_input(res, str(run_dir / run_name)))
                if sel is not None and not parsed.failed:
                    parsed.observations.append(ObservationData("metadata", "fs:partition", json.dumps(
                        {**sel.as_dict(), "evidence_sha256": rec.sha256, "view_sha256": view_sha, "view_method": "bounded_copy_of_the_partition_bytes",
                         "sector_size_bytes": P.SECTOR, "mmls_run_id": self._partition_run_id(job), "fls_offset_option": "not used (the view starts at the filesystem)"},
                        sort_keys=True)))
                bad = self._validate(parsed)
                status, error = ("failed", bad) if bad else (("failed", parsed.error) if parsed.failed else ("completed", ""))
            except Exception as e:  # noqa: BLE001 - the output is untrusted: a parser blow-up is a failed run
                parsed, status, error = None, "failed", f"output could not be processed ({type(e).__name__})"
        use = parsed if status == "completed" else None
        obs = [Observation(str(uuid.uuid4()), run_id, rec.case_id, job.evidence_id, o.kind, o.key, o.value_json, finished)
               for o in (use.observations if use else [])]
        iso = dict(sr.isolation)
        run = AnalysisRun(run_id, rec.case_id, job.evidence_id, job.tool, version,
                          (f"{self.backend.name}:{next((a for a in adapter.container_argv('/input/x') if a.startswith('/opt/')), adapter.container_argv('/input/x')[0])}" if self.backend.uses_container_paths else adapter.probe().path),
                          adapter.adapter_version, status, job.requested_by, started, finished, rec.sha256,
                          post.computed_sha256 or "0" * 64, [str(a) for a in argv], res.exit_code, ft.as_dict(),
                          {**adapter.limits.as_dict(), "network_isolated": res.network_isolated,
                           "backend": self.backend.name}, _CTRL.sub("?", res.stderr[:2000].decode("utf-8", "replace")),
                          error[:1000], hashlib.sha256(res.stdout).hexdigest(), len(obs), bool(use and use.truncated))
        prov = RunProvenance(run_id, job.id, self.cfg.worker_id, v.attempt, self.backend.name,
                             iso.get("rootfs_sha256", ""), job.profile, iso)
        try:
            raws = [self.raw.write(run_id, "stdout", res.stdout, res.output_limit),
                    self.raw.write(run_id, "stderr", res.stderr, len(res.stderr) >= 64 * 1024)]
            if xres is not None:
                raws.append(self.raw.write(run_id, "stdout_crosscheck", xres.stdout, xres.output_limit))
            svc._anchor(repo.record_job_result(job.id, self.cfg.worker_id, svc.clock(), run, obs, prov, raws))
        except LeaseLostError:
            log.warning("job %s: lease lost before the result could be recorded; result discarded", job.id)
            self.raw.discard_run(run_id)
            return
        except BaseException:
            # quota exhausted, disk error, database outage, ...: nothing was recorded, so nothing may stay behind
            self.raw.discard_run(run_id)
            raise
        log.info("job %s finished: run %s status=%s observations=%d", job.id, run_id, status, len(obs))

    def _crosscheck_argv(self, adapter, run_dir, run_name):
        if self.backend.uses_container_paths:
            return adapter.crosscheck_container_argv(f"/input/{run_name}")
        return adapter.crosscheck_build_argv(adapter.probe(), os.path.join(str(run_dir), run_name))

    def _partition_artifact(self, job):
        try:
            art = self.repo.get_artifact(job.partition_artifact_id) if job.partition_artifact_id else None
        except NotFoundError:
            art = None
        if art is None or art.case_id != job.case_id or art.evidence_id != job.evidence_id or art.type != "disk_partition":
            return None
        return art

    def _partition_run_id(self, job):
        art = self._partition_artifact(job)
        return art.run_id if art else None

    def _select_partition(self, v, src):
        """Resolve the job's partition against the evidence file about to be copied. -> (selection, None) or (None, (reason, detail))."""
        job = v.job
        art = self._partition_artifact(job)
        if art is None:
            return None, ("partition_artifact_not_found", "the job's partition artifact is missing, of another case or evidence item, or not a disk_partition")
        try:
            return P.resolve(art.id, art.attrs, str(src)), None
        except P.PartitionRejected as e:
            return None, (e.code, e.detail)

    @staticmethod
    def _validate(parsed) -> str:
        """Observations come from untrusted output: bound their number, kinds, key/value sizes and JSON validity."""
        if len(parsed.observations) > MAX_OBS:
            return "too many observations"
        for o in parsed.observations:
            if o.kind not in OBS_KINDS or not isinstance(o.key, str) or not o.key or len(o.key) > MAX_KEY \
                    or not isinstance(o.value_json, str) or len(o.value_json) > MAX_VALUE:
                return "invalid observation from tool output"
            try:
                json.loads(o.value_json)
            except ValueError:
                return "observation value is not valid JSON"
        return ""
