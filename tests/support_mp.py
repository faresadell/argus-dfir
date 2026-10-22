"""Phase 16 fixtures: REAL worker OS processes (`python -m argus_worker run`, or the test-only tests/isolation/mp_worker_main.py when a hung tool is
needed) against a REAL database shared between processes (SQLite file, or PostgreSQL 16 with split API/worker roles), real runc, real Sleuth Kit.
The test process is the API side: it creates users/cases/evidence, submits jobs and reads results through the real service (real clock).

Everything a test starts is tracked and killed in cleanup (processes and their sandbox containers), so a failing test cannot leave runaways behind.
Waits poll observable state with an upper bound; no assertion depends on a guessed sleep."""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT / "packages" / "core", ROOT / "services" / "worker", ROOT / "tests"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import support_files  # noqa: E402
from support import force_remove  # noqa: E402
from support_sandbox import require_runc  # noqa: E402
from support_worker import PW, upw  # noqa: E402

PSYCOPG = os.environ.get("ARGUS_PSYCOPG_PATH", "/home/claude/thirdparty/psycopg/psycopg")      # same default as tests/support.py
MAIN = ROOT / "tests" / "isolation" / "mp_worker_main.py"
RECMAIN = ROOT / "tests" / "isolation" / "mp_reconciler_main.py"
LEASE_S = 15            # the smallest lease the configuration accepts
FILES = {"a/keep.txt": (b"AAAA\n", 1700000000), "b/other.txt": (b"BBB\n", 1700000002)}


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False


class MpCase(unittest.TestCase):
    seccomp_mode = "denylist"
    max_attempts = 3
    BACKEND = "sqlite"

    # ---- database hooks (PostgreSQL variant overrides) --------------------------------------------------------------------
    def open_api_service(self):
        from argus_core.passwords import Argon2idHasher, Argon2Params
        from argus_core.service import EvidenceService
        from argus_core.session_auth import PasswordSessionAuthenticator
        hasher = Argon2idHasher(Argon2Params(64, 1, 1), production=False)
        return EvidenceService.open(self.data, lambda repo: PasswordSessionAuthenticator(repo, hasher=hasher),
                                    job_max_attempts=self.max_attempts, inprocess_analysis=False)

    def db_env(self) -> dict:
        """Database settings of the WORKER processes."""
        return {"ARGUS_DB_BACKEND": "sqlite"}

    def api_db_env(self) -> dict:
        """Database settings of API-side client processes (submitters)."""
        return self.db_env()

    def disturb_database(self, seconds: float) -> None:
        """Make the database temporarily unavailable to the worker processes (backend specific)."""
        raise NotImplementedError

    # ---- setup / teardown -------------------------------------------------------------------------------------------------
    def setUp(self):
        support_files.require_exiftool()
        support_files.require_fls()
        support_files.require_mmls()
        support_files.require_ext_tools()
        self.backend = require_runc(seccomp_mode=self.seccomp_mode)
        self.tmp = Path(tempfile.mkdtemp(prefix="argus-mp-test-"))
        self.addCleanup(force_remove, self.tmp)
        self.addCleanup(self.reap_everything)
        self.data = self.tmp / "data"
        self.procs: dict = {}
        self.svc = self.open_api_service()
        self.svc.authenticator.bootstrap_admin("root.admin", PW)
        admin = self.svc.authenticator.login("root.admin", PW).principal
        for n in ("alice", "bob"):
            self.svc.create_user(admin, n, upw(n), "examiner")
        self.alice = self.svc.authenticator.login("alice", upw("alice")).principal
        self.bob = self.svc.authenticator.login("bob", upw("bob")).principal
        self.case = self.svc.create_case(self.alice, "mp case")
        self.state_dir, self.work_dir, self.raw_dir = self.tmp / "wstate", self.tmp / "wwork", self.tmp / "wraw"
        self.logs = self.tmp / "logs"
        self.logs.mkdir()

    def reap_everything(self):
        for name, p in list(self.procs.items()):
            if p.poll() is None:
                p.kill()
            try:
                p.wait(timeout=20)
            except subprocess.TimeoutExpired:
                pass
        root = self.state_dir / "root"
        if root.is_dir():
            r = subprocess.run(["runc", "--root", str(root), "list", "-q"], capture_output=True, text=True)
            for cid in r.stdout.split():
                subprocess.run(["runc", "--root", str(root), "delete", "--force", cid], capture_output=True)

    # ---- evidence -----------------------------------------------------------------------------------------------------------
    def image(self, name, who=None, case=None, extra=None):
        files = dict(FILES)
        files[f"u/{name}-only.txt"] = (f"unique to {name}\n".encode(), 1700000100)
        files.update(extra or {})
        p = support_files.make_ext_image(self.tmp / f"{name}.img", files)
        return self.svc.ingest(who or self.alice, (case or self.case).id, p)

    def sha(self, rec):
        import hashlib
        return hashlib.sha256(self.svc.store.path_for(rec.storage_relpath).read_bytes()).hexdigest()

    # ---- processes ------------------------------------------------------------------------------------------------------------
    def env_for(self, wid, fault=None, **extra) -> dict:
        e = {k: v for k, v in os.environ.items() if not k.startswith("ARGUS_")}
        e.update({"ARGUS_ENV": "development", "ARGUS_DATA_DIR": str(self.data), "ARGUS_WORKER_BACKEND": "runc",
                  "ARGUS_WORKER_ROOTFS_DIR": str(self.backend.base), "ARGUS_WORKER_STATE_DIR": str(self.state_dir),
                  "ARGUS_WORKER_WORK_DIR": str(self.work_dir), "ARGUS_WORKER_RAW_DIR": str(self.raw_dir),
                  "ARGUS_WORKER_LEASE_SECONDS": str(LEASE_S), "ARGUS_WORKER_POLL_SECONDS": "0.2",
                  "ARGUS_WORKER_BACKOFF_SECONDS": "1", "ARGUS_WORKER_ID": wid, "ARGUS_WORKER_SECCOMP": self.seccomp_mode,
                  "ARGUS_WORKER_STATUS_SECONDS": "5", "PYTHONPATH": os.pathsep.join([str(ROOT / d) for d in ("packages/core", "services/worker", "tests")] + [PSYCOPG]),
                  "ARGUS_PSYCOPG_PATH": PSYCOPG})
        e.update(self.db_env())
        if fault:
            e["ARGUS_TEST_FAULT"] = fault
        e.update({k: str(v) for k, v in extra.items()})
        return e

    def start_worker(self, wid, fault=None, cmd="run", **extra) -> subprocess.Popen:
        """A real worker OS process. Without `fault` it is exactly `python -m argus_worker run`."""
        args = [sys.executable, "-I", "-m", "argus_worker", cmd] if not fault else [sys.executable, "-I", str(MAIN)]
        if not fault:
            args = [sys.executable, "-m", "argus_worker", cmd]
        log = open(self.logs / f"{wid}.log", "ab")
        self.addCleanup(log.close)
        p = subprocess.Popen(args, env=self.env_for(wid, fault, **extra), stdout=log, stderr=subprocess.STDOUT, cwd=str(self.tmp),
                             stdin=subprocess.DEVNULL)
        self.procs[wid] = p
        return p

    def reconciler(self, *args, fault=None, wid="rec", timeout=120, **extra) -> subprocess.CompletedProcess:
        """Runs the node reconciler as a real OS process and waits for it (`--once`). With `fault` the TEST-ONLY entry point kills it at that point."""
        argv = [sys.executable, "-I", str(RECMAIN), *(args or ("--once",))] if fault else [sys.executable, "-m", "argus_worker", "reconcile", *(args or ("--once",))]
        env = self.env_for(wid, **extra)
        if fault:
            env["ARGUS_TEST_RECONCILE_FAULT"] = fault
        return subprocess.run(argv, env=env, capture_output=True, text=True, timeout=timeout, cwd=str(self.tmp), stdin=subprocess.DEVNULL)

    def start_reconciler(self, wid="rec", *args, **extra) -> subprocess.Popen:
        """The stand-alone supervisor: `python -m argus_worker reconcile --loop` as a real OS process."""
        log = open(self.logs / f"{wid}.log", "ab")
        self.addCleanup(log.close)
        p = subprocess.Popen([sys.executable, "-m", "argus_worker", "reconcile", *(args or ("--loop",))], env=self.env_for(wid, **extra), stdout=log,
                             stderr=subprocess.STDOUT, cwd=str(self.tmp), stdin=subprocess.DEVNULL)
        self.procs[wid] = p
        return p

    def worker_log(self, wid) -> str:
        return (self.logs / f"{wid}.log").read_text(errors="replace")

    def wait_for(self, cond, what, seconds=90):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            v = cond()
            if v:
                return v
            time.sleep(0.1)
        logs = {n: self.worker_log(n)[-1500:] for n in self.procs if (self.logs / f"{n}.log").exists()}
        self.fail(f"timed out waiting for {what}\n" + "\n".join(f"--- {n}\n{t}" for n, t in logs.items()))

    def job(self, job_id):
        return self.svc.repo.get_job(job_id)

    def wait_state(self, job_id, states, seconds=90):
        states = (states,) if isinstance(states, str) else tuple(states)
        return self.wait_for(lambda: (j := self.job(job_id)).state in states and j, f"job {job_id} in {states}", seconds)

    def submit(self, rec, tool="sleuthkit", who=None):
        return self.svc.submit_analysis(who or self.alice, rec.id, tool)

    def events(self, job_id):
        return [e for e in self.svc.repo.job_events(job_id) if e["state"] != "heartbeat"]

    def obs(self, run_id):
        return {o.key: json.loads(o.value) for o in self.svc.repo.observations_for_run(run_id)}

    def raws(self, run_id):
        return {r.stream: r for r in self.svc.repo.raw_outputs_for_run(run_id)}

    # ---- host-visible leftovers ------------------------------------------------------------------------------------------------
    def containers(self):
        r = subprocess.run(["runc", "--root", str(self.state_dir / "root"), "list", "-q"], capture_output=True, text=True)
        return r.stdout.split()

    def bundles(self):
        return sorted(d.name for d in self.state_dir.glob("job-*")) if self.state_dir.is_dir() else []

    def workspaces(self):
        return sorted(d.name for d in self.work_dir.iterdir()) if self.work_dir.is_dir() else []

    def marker_pids(self, marker):
        out = []
        for d in Path("/proc").iterdir():
            if d.name.isdigit():
                try:
                    if marker.encode() in (d / "cmdline").read_bytes() and int(d.name) != os.getpid():
                        out.append(int(d.name))
                except OSError:
                    pass
        return out

    # ---- process helpers -----------------------------------------------------------------------------------------------------------
    def proc_state(self, pid) -> str:
        try:
            return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
        except OSError:
            return "gone"

    def stop_worker(self, wid, sig=signal.SIGTERM, seconds=45):
        p = self.procs[wid]
        if p.poll() is None:
            p.send_signal(sig)
        return p.wait(timeout=seconds)

    def submitters(self, specs, *, user="alice", password=None, tool="sleuthkit"):
        """Starts one client OS process per (evidence_id, partition_id|None); they all submit at the same moment (go-file). Returns the parsed outputs."""
        go = self.tmp / f"go-{len(list(self.tmp.glob('go-*')))}"
        e = {k: v for k, v in os.environ.items() if not k.startswith("ARGUS_")}
        e.update({"ARGUS_ENV": "development", "ARGUS_DATA_DIR": str(self.data), "ARGUS_AUTH": "session", "ARGUS_TEST_USER": user,
                  "ARGUS_TEST_PASS": password or upw(user), "ARGUS_TEST_MAX_ATTEMPTS": str(self.max_attempts)})
        e.update(self.api_db_env())
        procs = []
        for ev, part in specs:
            procs.append(subprocess.Popen([sys.executable, "-I", str(ROOT / "tests" / "isolation" / "mp_submit.py"), ev, tool, str(go), part or "-"],
                                          env={**e, "PYTHONPATH": os.pathsep.join(str(ROOT / d) for d in ("packages/core", "tests"))},
                                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True))
        for p in procs:
            self.assertEqual(p.stdout.readline().strip(), "READY", p.stderr.read() if p.poll() is not None else "")
        go.write_text("go")
        out = []
        for p in procs:
            o, err = p.communicate(timeout=120)
            self.assertEqual(p.returncode, 0, err)
            out.append(json.loads(o.strip().splitlines()[-1]))
        return out

    def assert_nothing_left(self, marker=None):
        self.assertEqual(self.containers(), [], "runc containers left behind")
        self.assertEqual(self.bundles(), [], "sandbox bundle directories left behind")
        self.assertEqual(self.workspaces(), [], "job workspaces left behind")
        if marker:
            self.assertEqual(self.marker_pids(marker), [], "tool processes left behind")

    def orphan_raw_runs(self):
        known = {r.id for rec in self.all_runs() for r in [rec]}
        return sorted(d.name for d in self.raw_dir.iterdir() if d.is_dir() and d.name not in known) if self.raw_dir.is_dir() else []

    def all_runs(self):
        out = []
        for case in (self.case,):
            for ev in self.svc.repo.list_evidence(case.id):
                out += self.svc.repo.runs_for_evidence(ev.id)
        return out
