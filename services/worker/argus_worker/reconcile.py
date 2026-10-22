"""Node-local reconciliation of what dead worker processes left behind (Phase 17).

Runs as `python -m argus_worker reconcile [--once | --loop]`: a process that claims and executes NO jobs, needs no sandbox self-test, and therefore
works when no job-processing worker is alive on the node (the Phase 16 limitation). The same `Reconciler.sweep` is what a worker calls before a
claim, so both follow one set of rules (sandbox/owner.py: only a PROVABLY dead owner on THIS host/boot/PID-namespace allows destructive cleanup).

What it never does: touch job state (leases, fencing and cancellation stay with the queue), touch the evidence store, delete anything without a
valid ownership record of a dead owner, follow symlinks, or act on another host's resources. Raw output of a dead attempt that no database row
references is MOVED to a retained quarantine, not deleted. Without a database it still reclaims containers, bundles and workspaces (they need no
database to be judged); raw-output decisions and the audit entries wait for the database.

Every action is appended (fsync) to a local journal `<state_dir>/reconcile-journal.jsonl` BEFORE it is reported anywhere else, and replayed into
the tamper-evident audit chain when the database is reachable (at least once: an entry carries its journal id; a crash between the audit write and
the sync mark can repeat one audit entry, never lose one)."""
from __future__ import annotations

import fcntl
import json
import logging
import os
import socket
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from argus_core.sandbox import owner

from .rawstore import RawStore
from .settings import WorkerSettings

log = logging.getLogger("argus.reconcile")
JOURNAL, SYNCED, PASS_LOCK, SUPERVISOR_LOCK, STATUS = "reconcile-journal.jsonl", "reconcile-journal.synced", "reconcile-pass.lock", "reconciler.lock", "reconciler-status.json"
EXIT_ALREADY_RUNNING = 75          # EX_TEMPFAIL: another reconciler holds the node lock
MAX_JOURNAL_SYNC = 500             # bound of audit entries written per sweep


class AlreadyRunning(Exception):
    pass


@contextmanager
def _flock(path: Path, *, blocking: bool, timeout_s: float = 60.0):
    """An advisory lock on a file. The kernel drops it when the process dies (also on SIGKILL), so a crashed holder never leaves it stuck."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        deadline = time.monotonic() + timeout_s
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if not blocking:
                    raise AlreadyRunning(str(path)) from None
                if time.monotonic() > deadline:
                    raise TimeoutError(f"could not lock {path} within {timeout_s}s") from None
                time.sleep(0.05)
        yield
    finally:
        os.close(fd)                                   # releases the lock


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


class Reconciler:
    def __init__(self, cfg: WorkerSettings, backend, *, repo=None, svc=None, raw: Optional[RawStore] = None, hooks: Optional[dict] = None,
                 open_db=None) -> None:
        self.cfg, self.backend, self.repo, self.svc = cfg, backend, repo, svc
        self.open_db = open_db                         # optional callable -> (repo, svc), tried again at every sweep while the database is unreachable
        self.raw = raw or RawStore(cfg.raw_dir)
        self.hooks = hooks or {}                        # tests only: called at named points inside a sweep to simulate a crash there
        self.state = Path(cfg.state_dir)
        self.me = {"pid": os.getpid(), "host": socket.gethostname()}
        self._seen_ambiguous: set = set()
        self.last: dict = {}

    def _hook(self, name, *a):
        h = self.hooks.get(name)
        if h:
            h(*a)

    # ---- journal ---------------------------------------------------------------------------------------------------------------------------
    def _journal(self, entry: dict) -> None:
        entry = {"id": str(uuid.uuid4()), "at": now_iso(), "reconciler": {**self.me, "start": owner._starttime(os.getpid())}, **entry}
        self.state.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(self.state / JOURNAL, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        try:
            os.write(fd, (json.dumps(entry, sort_keys=True) + "\n").encode())
            os.fsync(fd)
        finally:
            os.close(fd)

    def journal_entries(self) -> list:
        try:
            lines = (self.state / JOURNAL).read_text().splitlines()
        except OSError:
            return []
        out = []
        for ln in lines:
            try:
                out.append(json.loads(ln))
            except ValueError:
                continue                                 # a torn last line after a crash is skipped, never fatal
        return out

    def _sync_audit(self) -> dict:
        """Replay unsynced journal entries into the audit chain. Returns {"synced": n, "pending": m}. Needs the database."""
        if self.repo is None or self.svc is None:
            return {"synced": 0, "pending": -1}
        marker = self.state / SYNCED
        try:
            done = int(marker.read_text().strip() or 0)
        except (OSError, ValueError):
            done = 0
        try:
            raw = (self.state / JOURNAL).read_bytes()
        except OSError:
            return {"synced": 0, "pending": 0}
        pos, synced, host = 0, 0, socket.gethostname()
        for line in raw.splitlines(keepends=True):
            end = pos + len(line)
            if end <= done:
                pos = end
                continue
            if synced >= MAX_JOURNAL_SYNC:
                break
            try:
                e = json.loads(line)
            except ValueError:
                pos = end
                continue
            self.svc._anchor(self.repo.append_audit(now_iso(), f"reconciler:{host}", f"node_{e.get('action', 'event')}", "node", host,
                                                    {k: e.get(k) for k in ("id", "at", "resource", "name", "verdict", "action", "ok", "error", "cid", "owner", "run_id", "reconciler")}))
            pos = end
            synced += 1
            tmp = self.state / (SYNCED + ".tmp")
            tmp.write_text(str(pos))
            os.replace(tmp, marker)
        pending = max(0, len(raw) - pos)
        return {"synced": synced, "pending": pending}

    # ---- one pass ------------------------------------------------------------------------------------------------------------------------------
    def _workspaces(self) -> list:
        out = []
        wd = Path(self.cfg.work_dir)
        if not wd.is_dir():
            return out
        for d in sorted([*wd.glob("job-*"), *wd.glob(".new-*")]):
            if d.is_symlink() or not d.is_dir():
                continue
            rec = owner.read(d)
            verdict = "ambiguous" if rec is None else owner.classify(rec)
            if verdict == "alive":
                continue
            item = {"resource": "workspace", "name": d.name, "cid": None, "verdict": verdict, "action": "left_alone_ambiguous", "ok": True, "error": None,
                    "owner": rec}
            if verdict == "dead":
                self._hook("before_workspace_remove", d.name)
                if owner.remove_tree(d):
                    item["action"] = "reclaimed"
                else:
                    item.update(action="partial", ok=False, error="workspace could not be removed completely; the record was kept")
            out.append(item)
        return out

    def _raw(self) -> tuple[list, bool]:
        """(items, db_ok). Needs the database: a dead attempt's run directory may only be moved when NO row references it."""
        items = []
        root = self.raw.root
        for d in sorted(root.iterdir()) if root.is_dir() else []:
            if d.name.startswith(".") or d.is_symlink() or not d.is_dir():
                continue
            rec = owner.read(d)
            if rec is None or owner.classify(rec) != "dead":
                continue                                  # alive, ambiguous or legacy: only the existing age-gated sweep may ever remove it
            if self.repo is None:
                return items, False
            try:
                referenced = bool(self.repo.raw_outputs_for_run(d.name))
            except Exception:  # noqa: BLE001 - any database trouble defers the decision
                log.warning("database unavailable: raw output decisions deferred")
                return items, False
            item = {"resource": "raw_output", "name": d.name, "run_id": d.name, "cid": None, "verdict": "dead", "owner": rec, "ok": True, "error": None}
            if referenced:
                continue                                  # committed before the owner died: valid, kept untouched
            try:
                self._hook("before_raw_quarantine", d.name)
                dst = self.raw.quarantine(d.name, {"reason": "dead_owner_no_database_row", "owner": rec, "node": socket.gethostname()})
                item.update(action="quarantined", quarantine=dst.name)
            except Exception as e:  # noqa: BLE001
                item.update(action="error", ok=False, error=f"{type(e).__name__}: {e}"[:200])
            items.append(item)
        return items, True

    def sweep(self, *, database: bool = True) -> dict:
        """One reconciliation pass; idempotent and safe to repeat after a crash. Serialised node-wide (workers and reconcilers share the lock)."""
        with _flock(self.state / PASS_LOCK, blocking=True, timeout_s=60.0):
            items = []
            reap = getattr(self.backend, "reconcile_bundles", None)
            if reap is not None:
                items += reap(hooks=self.hooks)
            items += self._workspaces()
            db_ok = None                                  # None: the database was not consulted in this pass
            if database:
                if self.repo is None and self.open_db is not None:
                    try:
                        self.repo, self.svc = self.open_db()
                    except Exception:  # noqa: BLE001 - an unreachable database must not stop local reclamation
                        db_ok = False
                        log.warning("database unreachable: raw-output decisions and audit entries deferred")
                if self.repo is not None:
                    raw_items, db_ok = self._raw()
                    items += raw_items
            for it in items:
                key = (it["resource"], it["name"], it["action"])
                if it["action"] == "left_alone_ambiguous":
                    if key in self._seen_ambiguous:
                        continue
                    self._seen_ambiguous.add(key)
                self._journal({k: it.get(k) for k in ("resource", "name", "cid", "verdict", "action", "ok", "error", "owner", "run_id", "quarantine")})
            purged = []
            try:
                purged = self.raw.purge_quarantine(retention_s=self.cfg.quarantine_days * 86400.0)
            except OSError:
                log.exception("quarantine purge failed")
            for name in purged:
                self._journal({"resource": "quarantine", "name": name, "verdict": "expired", "action": "purged", "ok": True, "error": None})
            unmatched = []
            if hasattr(self.backend, "unmatched_containers"):
                unmatched = self.backend.unmatched_containers()
            audit = {"synced": 0, "pending": -1}
            if database and self.repo is not None and db_ok is not False:
                try:
                    audit = self._sync_audit()
                except Exception:  # noqa: BLE001 - the journal keeps the entries; the next sweep retries
                    db_ok = False
                    log.warning("audit sync deferred: database unavailable")
            summary = {"at": now_iso(), "reclaimed": sum(1 for i in items if i["action"] in ("reclaimed", "quarantined")),
                       "left_alone": sum(1 for i in items if i["action"].startswith("left_alone")), "errors": sum(1 for i in items if not i["ok"]),
                       "purged": len(purged), "unmatched_containers": unmatched, "database_ok": db_ok, "audit": audit, "items": items}
            self.last = summary
            return summary

    # ---- supervisor ---------------------------------------------------------------------------------------------------------------------------------
    def write_status(self, extra: Optional[dict] = None) -> None:
        doc = {"pid": os.getpid(), "host": socket.gethostname(), "start": owner._starttime(os.getpid()), "boot": owner.boot_id(),
               "written_at": now_iso(), "interval_s": self.cfg.reconcile_interval_s,
               **{k: v for k, v in self.last.items() if k != "items"}, **(extra or {})}
        self.state.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = self.state / (STATUS + ".tmp")
        tmp.write_text(json.dumps(doc, sort_keys=True))
        os.replace(tmp, self.state / STATUS)

    def run(self, stop, *, once: bool = False) -> int:
        """`once`: one pass (no supervisor lock, no status file: it may run beside a supervisor; the pass lock serialises them). Otherwise the
        stand-alone supervisor: at most one per node (non-blocking lock; the kernel frees it when the process dies, also after a reboot)."""
        if once:
            self.sweep()
            return 0
        try:
            lock = _flock(self.state / SUPERVISOR_LOCK, blocking=False)
            lock.__enter__()
        except AlreadyRunning:
            log.error("another reconciler already runs on this node (lock %s)", self.state / SUPERVISOR_LOCK)
            return EXIT_ALREADY_RUNNING
        try:
            log.info("reconciler starting pid=%s host=%s", os.getpid(), socket.gethostname())
            while True:
                err = None
                try:
                    s = self.sweep()
                    if s["reclaimed"] or s["errors"]:
                        log.warning("reconciled: reclaimed=%s errors=%s left_alone=%s", s["reclaimed"], s["errors"], s["left_alone"])
                except Exception as e:  # noqa: BLE001 - a sweep failure must never end the supervisor
                    err = f"{type(e).__name__}: {e}"[:300]
                    log.exception("reconcile sweep failed")
                self.write_status({"last_error": err})
                if stop.wait(self.cfg.reconcile_interval_s):
                    break
            log.info("reconciler stopped")
            return 0
        finally:
            lock.__exit__(None, None, None)


def health(state_dir: Path, *, max_age_s: Optional[float] = None) -> tuple[int, dict]:
    """(exit code, status doc) for `argus_worker reconcile --status`: 0 healthy, 1 stale/unhealthy, 2 no status. A status file proves a reconciler
    WROTE it; it is trusted only when its process still exists with the recorded start time on this boot and it is not older than 3 intervals."""
    try:
        doc = json.loads((Path(state_dir) / STATUS).read_text())
    except (OSError, ValueError):
        return 2, {"healthy": False, "reason": "no status file: no reconciler has run on this node"}
    why = []
    rec = {"host": doc.get("host"), "boot": doc.get("boot"), "pid": doc.get("pid"), "start": doc.get("start") or ""}
    if not isinstance(rec["pid"], int) or owner.classify(rec) != "alive":
        why.append("the reconciler process that wrote the status is not running")
    try:
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(doc["written_at"])).total_seconds()
    except (KeyError, ValueError, TypeError):
        age = float("inf")
    limit = max_age_s if max_age_s is not None else 3 * float(doc.get("interval_s") or 10) + 5
    if age > limit:
        why.append(f"status is {age:.0f}s old (limit {limit:.0f}s)")
    if doc.get("last_error"):
        why.append(f"last sweep failed: {doc['last_error']}")
    return (0 if not why else 1), {**doc, "healthy": not why, "reasons": why, "age_s": round(age, 1)}
